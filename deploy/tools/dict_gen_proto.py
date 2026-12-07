"""从任务源码中启发式生成 libFuzzer 字典与最小种子（原型，不动生产代码）。

只读源码文本，不执行、不依赖 Docker。提取的条目：

1. C/C++/Go/Python 源码里的字符串与字节字面量（含转义）；
2. 十六进制常量（0xAB / \xAB）；
3. memcmp/strcmp/memcpy/strncmp 等调用的字符串实参（置高优先级）；
4. #define 宏展开为字符串/数值的定义。

输出：

* `<fuzzer>.dict` —— libFuzzer 字典格式，每行 `"escaped"` 或 `\xAB`；
* `seeds/` 下若干最小二进制种子（单 token、token 重复、token 拼接），并写 `seeds_manifest.json`。

全部启发式，不保证命中；只作为无官方语料时的兜底增益。
"""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

# 可扫描的源码后缀。
SOURCE_SUFFIXES = frozenset(
    {
        ".c",
        ".cc",
        ".cpp",
        ".cxx",
        ".h",
        ".hpp",
        ".hxx",
        ".go",
        ".rs",
        ".py",
        ".m",
        ".mm",
        ".swift",
    }
)

# 被判定为无意义或过于常见而不值得进字典的短字符串（小写后比对）。
NOISE_TOKENS = frozenset(
    {
        "",
        " ",
        "null",
        "none",
        "true",
        "false",
        "error",
        "err",
        "ok",
        "fail",
        "failed",
        "success",
        "warning",
        "info",
        "debug",
        "trace",
        "log",
        "print",
        "printf",
        "fprintf",
        "stderr",
        "stdout",
        "stdin",
        "exit",
        "return",
        "include",
        "define",
        "ifndef",
        "endif",
        "typedef",
        "struct",
        "union",
        "enum",
        "static",
        "extern",
        "const",
        "volatile",
        "unsigned",
        "signed",
        "int",
        "char",
        "void",
        "long",
        "short",
        "float",
        "double",
        "size_t",
        "uint8_t",
        "uint16_t",
        "uint32_t",
        "uint64_t",
        "int8_t",
        "int16_t",
        "int32_t",
        "int64_t",
        "bool",
        "namespace",
        "using",
        "class",
        "template",
        "typename",
        "public",
        "private",
        "protected",
        "virtual",
        "override",
        "new",
        "delete",
        "malloc",
        "free",
        "calloc",
        "realloc",
        "memcpy",
        "memset",
        "memcmp",
        "strcmp",
        "strcpy",
        "strlen",
        "sprintf",
        "snprintf",
        "fopen",
        "fread",
        "fwrite",
        "fclose",
        "read",
        "write",
        "open",
        "close",
        "socket",
        "bind",
        "listen",
        "accept",
        "connect",
        "send",
        "recv",
        "http",
        "https",
        "get",
        "post",
        "host",
        "user-agent",
        "content-type",
        "accept",
        "connection",
        "keep-alive",
        "application",
        "json",
        "xml",
        "text",
        "html",
        "charset",
        "utf-8",
        "utf8",
        "iso-8859-1",
        "boundary",
        "form-data",
        "filename",
        "name",
        "value",
        "type",
        "id",
        "key",
        "data",
        "buf",
        "buffer",
        "len",
        "length",
        "size",
        "count",
        "offset",
        "index",
        "ptr",
        "data",
        "payload",
        "request",
        "response",
        "status",
        "code",
        "message",
        "body",
        "header",
        "headers",
        "cookie",
        "session",
        "token",
        "auth",
        "authorization",
        "basic",
        "bearer",
    }
)

# 值得高优先级收录的 API：其字符串实参很可能是输入格式的 magic / 协议字段。
PRIORITY_CALLS = frozenset(
    {
        "memcmp",
        "strcmp",
        "strncmp",
        "strcasecmp",
        "strncasecmp",
        "memcpy",
        "strcpy",
        "strncpy",
        "strstr",
        "strchr",
        "sscanf",
        "fscanf",
        "scanf",
        "atoi",
        "atol",
        "strtol",
        "strtoul",
        "strtoll",
        "strtoull",
        "strtof",
        "strtod",
        "memchr",
        "strcmp",
        "bcmp",
        "strnlen",
        "strcspn",
        "strspn",
        "strtok",
    }
)

MAX_DICT_ENTRIES = 256
MAX_DICT_TOKEN_BYTES = 64
MIN_DICT_TOKEN_BYTES = 2
MAX_SEEDS = 64


def _unescape_c_string(raw: str) -> bytes:
    """把 C 风格字符串字面量内部（已去掉外层引号）解码为字节；失败返回原始 latin-1 编码。"""
    out = bytearray()
    i = 0
    n = len(raw)
    while i < n:
        ch = raw[i]
        if ch == "\\" and i + 1 < n:
            nxt = raw[i + 1]
            simple = {
                "n": b"\n",
                "t": b"\t",
                "r": b"\r",
                "v": b"\v",
                "b": b"\b",
                "f": b"\f",
                "a": b"\a",
                "\\": b"\\",
                "\"": b'"',
                "'": b"'",
                "?": b"?",
            }
            if nxt in simple:
                out += simple[nxt]
                i += 2
                continue
            if nxt == "x" and i + 3 < n and _is_hex(raw[i + 2]) and _is_hex(raw[i + 3]):
                out.append(int(raw[i + 2 : i + 4], 16))
                i += 4
                continue
            if nxt in "01234567" and i + 4 < n and all(c in "01234567" for c in raw[i + 2 : i + 5]):
                try:
                    out.append(int(raw[i + 2 : i + 5], 8) & 0xFF)
                except ValueError:
                    out.append(ord(ch))
                i += 5
                continue
            # 未识别转义：保留反斜杠本身。
            out.append(ord(ch))
            i += 1
            continue
        out.append(ord(ch))
        i += 1
    return bytes(out)


def _is_hex(ch: str) -> bool:
    return ch in "0123456789abcdefABCDEF"


def _escape_dict_token(token: bytes) -> str:
    """把字节序列编码为 libFuzzer 字典条目。"""
    if not token:
        return '""'
    # 尽量用可读字符；不可打印字符用 \xHH。
    parts: list[str] = []
    for b in token:
        if 32 <= b < 127 and b not in (0x5C, 0x22):  # 反斜杠和双引号需转义
            parts.append(chr(b))
        else:
            parts.append(f"\\x{b:02x}")
    body = "".join(parts)
    return f'"{body}"'


def _looks_like_noise(token: bytes) -> bool:
    if len(token) < MIN_DICT_TOKEN_BYTES:
        return True
    if len(token) > MAX_DICT_TOKEN_BYTES:
        return True
    low = token.decode("latin-1").lower().strip()
    if low in NOISE_TOKENS:
        return True
    # 纯数字且很短（如 "123"）：通常不是格式 magic，略。
    if len(token) <= 4 and token.isdigit():
        return True
    return False


_STRING_RE = re.compile(r'"((?:[^"\\]|\\.)*)"', re.S)
_CHAR_RE = re.compile(r"'([^'\\]|\\.)'")
_HEX_RE = re.compile(r"0x[0-9a-fA-F]+")
_HEX_ESC_RE = re.compile(r"\\x[0-9a-fA-F]{2}")
_OCT_ESC_RE = re.compile(r"\\[0-7]{1,3}")
_DEFINE_RE = re.compile(
    r"#\s*define\s+[A-Za-z_]\w*\s+(?:\"((?:[^\"\\]|\\.)*)\"|(0x[0-9a-fA-F]+)|(\d+))",
    re.M,
)
_BYTES_LIT_RE = re.compile(r"b\"((?:[^\"\\]|\\.)*)\"", re.S)
_RAW_STRING_RE = re.compile(r'R"([a-zA-Z0-9_]*?)\((.*?)\)\1"', re.S)
_GO_RAW_RE = re.compile(r"`([^`]*)`")


def _extract_from_c_like(text: str) -> list[bytes]:
    tokens: list[bytes] = []
    # 普通字符串字面量。
    for m in _STRING_RE.finditer(text):
        try:
            tokens.append(_unescape_c_string(m.group(1)))
        except Exception:
            continue
    # 字符常量。
    for m in _CHAR_RE.finditer(text):
        inner = m.group(1)
        try:
            if inner.startswith("\\"):
                b = _unescape_c_string(inner)
                if b:
                    tokens.append(b[:1])
            else:
                tokens.append(inner.encode("latin-1")[:1])
        except Exception:
            continue
    # 原始字符串 R"delim(...)delim"。
    for m in _RAW_STRING_RE.finditer(text):
        tokens.append(m.group(2).encode("utf-8", "replace"))
    # 十六进制常量：按字节拆分，只收长度>=2 的（>=1 个字节）。
    for m in _HEX_RE.finditer(text):
        hexdigits = m.group(0)[2:]
        if len(hexdigits) % 2 == 1:
            hexdigits = "0" + hexdigits
        try:
            tokens.append(bytes.fromhex(hexdigits))
        except ValueError:
            continue
    # \xAB 转义序列（字符串外部孤立的，如 #define MASK \xFF）。
    for m in _HEX_ESC_RE.finditer(text):
        try:
            tokens.append(bytes.fromhex(m.group(0)[2:]))
        except ValueError:
            continue
    # \NNN 八进制转义。
    for m in _OCT_ESC_RE.finditer(text):
        try:
            val = int(m.group(0)[1:], 8)
            if 0 <= val <= 255:
                tokens.append(bytes([val]))
        except ValueError:
            continue
    # #define XXX "..." / 0x... / 数字。
    for m in _DEFINE_RE.finditer(text):
        if m.group(1) is not None:
            try:
                tokens.append(_unescape_c_string(m.group(1)))
            except Exception:
                continue
        elif m.group(2) is not None:
            hexdigits = m.group(2)[2:]
            if len(hexdigits) % 2 == 1:
                hexdigits = "0" + hexdigits
            try:
                tokens.append(bytes.fromhex(hexdigits))
            except ValueError:
                continue
        elif m.group(3) is not None:
            try:
                val = int(m.group(3))
                if 0 <= val <= 0xFFFF:
                    tokens.append(val.to_bytes(2, "big"))
            except ValueError:
                continue
    return tokens


def _extract_from_go(text: str) -> list[bytes]:
    tokens: list[bytes] = []
    # 反引号原始字符串。
    for m in _GO_RAW_RE.finditer(text):
        tokens.append(m.group(1).encode("utf-8", "replace"))
    # 双引号字符串（含 \x 转义）。
    for m in _STRING_RE.finditer(text):
        try:
            tokens.append(_unescape_c_string(m.group(1)))
        except Exception:
            continue
    return tokens


def _extract_from_python(text: str) -> list[bytes]:
    tokens: list[bytes] = []
    for m in _BYTES_LIT_RE.finditer(text):
        try:
            tokens.append(_unescape_c_string(m.group(1)))
        except Exception:
            continue
    for m in _STRING_RE.finditer(text):
        try:
            tokens.append(_unescape_c_string(m.group(1)).decode("latin-1").encode("utf-8"))
        except Exception:
            continue
    return tokens


def extract_tokens(text: str, hint: str | None = None) -> list[bytes]:
    """从一段源码文本里提取候选字典 token，去重、过滤噪声。"""
    tokens: list[bytes] = []
    lower = hint.lower() if hint else ""
    if lower.endswith(".go"):
        tokens.extend(_extract_from_go(text))
    elif lower.endswith(".py"):
        tokens.extend(_extract_from_python(text))
    else:
        # C/C++/Rust/等默认按 C 风格处理（大部分通用）。
        tokens.extend(_extract_from_c_like(text))

    seen: set[bytes] = set()
    result: list[bytes] = []
    for tok in tokens:
        if tok in seen:
            continue
        seen.add(tok)
        if _looks_like_noise(tok):
            continue
        result.append(tok)
    return result


def _find_priority_string_args(text: str) -> list[bytes]:
    """抓取 PRIORITY_CALLS 调用里的字符串实参（高优先级，优先进字典前列）。"""
    tokens: list[bytes] = []
    for name in PRIORITY_CALLS:
        # match CALL( ... "string" ... ) —— 只抓第一个双引号字符串实参。
        pattern = re.compile(
            r"\b" + re.escape(name) + r"\s*\([^)]*?\"((?:[^\"\\]|\\.)*)\"",
            re.S,
        )
        for m in pattern.finditer(text):
            try:
                tokens.append(_unescape_c_string(m.group(1)))
            except Exception:
                continue
    return tokens


@dataclass
class GenConfig:
    max_dict_entries: int = MAX_DICT_ENTRIES
    max_seed_count: int = MAX_SEEDS
    min_token_bytes: int = MIN_DICT_TOKEN_BYTES
    max_token_bytes: int = MAX_DICT_TOKEN_BYTES


@dataclass
class GenResult:
    dict_path: Path | None = None
    dict_entries: list[str] = field(default_factory=list)
    seeds: list[Path] = field(default_factory=list)
    seed_manifest: Path | None = None
    stats: dict = field(default_factory=dict)


def _token_priority(tok: bytes, priority: set[bytes]) -> int:
    if tok in priority:
        return 0
    # 较短的 magic / 常量更可能是格式标记。
    if len(tok) <= 4:
        return 1
    return 2


def generate_for_source(
    src_dir: Path,
    out_dir: Path,
    fuzzer_name: str | None = None,
    config: GenConfig | None = None,
) -> GenResult:
    """扫描 src_dir，生成字典与种子，写入 out_dir。"""
    config = config or GenConfig()
    out_dir.mkdir(parents=True, exist_ok=True)

    all_tokens: list[bytes] = []
    priority_tokens: set[bytes] = set()
    files_scanned = 0

    for root, _dirs, files in os.walk(src_dir):
        for fname in sorted(files):
            path = Path(root) / fname
            if path.suffix.lower() not in SOURCE_SUFFIXES:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except (OSError, UnicodeError):
                continue
            files_scanned += 1
            toks = extract_tokens(text, fname)
            all_tokens.extend(toks)
            for tok in _find_priority_string_args(text):
                priority_tokens.add(tok)
                all_tokens.append(tok)

    # 去重，优先级排序。
    seen: set[bytes] = set()
    ordered: list[bytes] = []
    for tok in sorted(all_tokens, key=lambda t: (_token_priority(t, priority_tokens), len(t), t)):
        if tok in seen:
            continue
        seen.add(tok)
        ordered.append(tok)
        if len(ordered) >= config.max_dict_entries:
            break

    dict_entries = [_escape_dict_token(tok) for tok in ordered]
    dict_path = None
    if dict_entries:
        stem = fuzzer_name or "fuzzer"
        dict_path = out_dir / f"{stem}.dict"
        dict_path.write_text("\n".join(dict_entries) + "\n", encoding="utf-8")

    # 构造种子：单 token、重复、两两拼接（受限）。
    seeds: list[Path] = []
    seed_manifest: Path | None = None
    if ordered:
        seed_dir = out_dir / "seeds"
        seed_dir.mkdir(parents=True, exist_ok=True)
        manifest_entries: list[dict] = []

        def add_seed(name: str, data: bytes) -> None:
            if len(seeds) >= config.max_seed_count:
                return
            p = seed_dir / name
            try:
                p.write_bytes(data)
            except OSError:
                return
            seeds.append(p)
            manifest_entries.append({"file": name, "bytes": len(data), "source": "generated"})

        used_names: set[str] = set()
        for idx, tok in enumerate(ordered):
            if len(seeds) >= config.max_seed_count:
                break
            name = f"seed-{idx:03d}-{hashlib.sha1(tok).hexdigest()[:8]}.bin"
            if name in used_names:
                continue
            used_names.add(name)
            add_seed(name, tok)
            # 重复 2x / 4x（短 token 更有价值）。
            if len(tok) <= 16:
                add_seed(f"seed-{idx:03d}-2x-{hashlib.sha1(tok).hexdigest()[:8]}.bin", tok * 2)
                add_seed(f"seed-{idx:03d}-4x-{hashlib.sha1(tok).hexdigest()[:8]}.bin", tok * 4)

        # 两两拼接（只取前 16 个高优先级 token，控制组合数）。
        top = ordered[:16]
        combo_idx = 0
        for i in range(len(top)):
            if len(seeds) >= config.max_seed_count:
                break
            for j in range(i + 1, len(top)):
                if len(seeds) >= config.max_seed_count:
                    break
                combo = top[i] + top[j]
                name = f"seed-combo-{combo_idx:03d}-{hashlib.sha1(combo).hexdigest()[:8]}.bin"
                combo_idx += 1
                if name in used_names:
                    continue
                used_names.add(name)
                add_seed(name, combo)

        seed_manifest = out_dir / "seeds_manifest.json"
        import json

        seed_manifest.write_text(
            json.dumps({"seeds": manifest_entries}, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    stats = {
        "files_scanned": files_scanned,
        "tokens_raw": len(all_tokens),
        "dict_entries": len(dict_entries),
        "seeds": len(seeds),
    }
    return GenResult(
        dict_path=dict_path,
        dict_entries=dict_entries,
        seeds=seeds,
        seed_manifest=seed_manifest,
        stats=stats,
    )


def scan_source_tree(
    src_dir: Path,
) -> dict[str, list[bytes]]:
    """按文件返回每个源码文件里提取的 token（用于调试/审计，不写入磁盘）。"""
    per_file: dict[str, list[bytes]] = {}
    for root, _dirs, files in os.walk(src_dir):
        for fname in sorted(files):
            path = Path(root) / fname
            if path.suffix.lower() not in SOURCE_SUFFIXES:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except (OSError, UnicodeError):
                continue
            per_file[str(path)] = extract_tokens(text, fname)
    return per_file


if __name__ == "__main__":
    import sys

    if len(sys.argv) < 3:
        print("usage: python dict_gen_proto.py <src_dir> <out_dir> [fuzzer_name]", file=sys.stderr)
        raise SystemExit(2)
    res = generate_for_source(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3] if len(sys.argv) > 3 else None)
    print(
        f"files_scanned={res.stats['files_scanned']} "
        f"dict_entries={res.stats['dict_entries']} "
        f"seeds={res.stats['seeds']}"
    )
    if res.dict_path:
        print(f"dict: {res.dict_path}")
    if res.seed_manifest:
        print(f"seed manifest: {res.seed_manifest}")
