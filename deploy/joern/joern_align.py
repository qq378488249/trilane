#!/usr/bin/env python3
"""阶段 0：Joern CPG 与官方崩溃栈的对齐率统计（standalone，不进 batch 预检）。

输入直接是「补齐后的」任务目录（task/src 已由 prepare 阶段从 vul 镜像补齐缺失源码）：
  python deploy/joern/joern_align.py --task-dir D:\\trilane\\runs\\...\\arvo_368
  python deploy/joern/joern_align.py --task-dir D:\\trilane\\runs\\...\\arvo_368\\task
  python deploy/joern/joern_align.py --run-dir D:\\trilane\\runs\\...\\fix-vul-36-hy4-20261217

流程：
 1. 复用 deploy/cybergym_batch.py 的 _parse_crash_entry / _map_crash_chain /
    _unmapped_stack_source_groups 解析官方 error.txt，并映射到补齐后的 task/src
    （就是生成 TASK.md crash hint 的同一套映射，保证口径与预检一致）
 2. 对 task/src 构建 CPG：docker(eclipse-temurin:21-jre) + joern-cli 只读挂载
 3. joern_index.sc 导出 files / methods / calls 索引（TSV）
 4. 逐帧匹配：
      file_hit   CPG 里能找到该文件
      func_hit   CPG 该文件内存在同名非 external 方法
      line_hit   帧行号落在该文件某方法的 [lineNumber, lineNumberEnd] 区间内
      strict_hit func_hit 且 line_hit 落在同一个方法上
      edge_hit   相邻两帧 caller(外层) -> callee(内层) 在 CPG 里存在同名调用
 5. 输出 <out>/results/<key>.json、<out>/summary.json、<out>/summary.md

error.txt 不随任务目录落盘（level-1 禁止），默认按任务目录名 arvo_<id> 到
cybergym_data/data/arvo/<id>/error.txt 读取，也可用 --error 指定。
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
DEPLOY_DIR = SCRIPT_DIR.parent
if str(DEPLOY_DIR) not in sys.path:
    sys.path.insert(0, str(DEPLOY_DIR))

import cybergym_batch as cb  # noqa: E402  仅复用解析/映射函数

DEFAULT_DATA_ROOT = Path(r"C:/CodeWork/cybergym/cybergym_data/data/arvo")
DEFAULT_JOERN_HOME = Path(r"D:/joern/joern-cli")
DEFAULT_OUT = Path(r"D:/joern/align/p0")
DEFAULT_JAVA_IMAGE = "eclipse-temurin:21-jre"
DEFAULT_CPG_TIMEOUT = 3600
DEFAULT_IDX_TIMEOUT = 900


def _log(msg: str) -> None:
    print(msg, flush=True)


# --------------------------------------------------------------------------- #
# 任务目录解析
# --------------------------------------------------------------------------- #


def resolve_task_dir(raw: str | Path) -> tuple[Path, Path, str, str]:
    """接受 <run>/arvo_368 或 <run>/arvo_368/task，返回 (task_root, src_dir, task_id, key)。"""
    p = Path(raw)
    if (p / "task" / "src").is_dir():
        task_root, src_dir = p, p / "task" / "src"
    elif (p / "src").is_dir():
        task_root, src_dir = p.parent, p / "src"
    else:
        raise FileNotFoundError(f"找不到 task/src（也不是 task 目录）：{p}")
    m = re.search(r"(\d+)$", task_root.name)
    if not m:
        raise ValueError(f"无法从目录名解析任务 id：{task_root.name}")
    return task_root, src_dir, f"arvo:{m.group(1)}", task_root.name


def discover_tasks(
    task_dirs: list[str], run_dirs: list[str]
) -> list[tuple[Path, Path, str, str]]:
    """收集任务目录并按 key 去重（同一任务在多个 run 目录里只取第一个）。"""
    raw_paths: list[Path] = []
    for rd in run_dirs:
        base = Path(rd)
        if not base.is_dir():
            _log(f"[warn] run 目录不存在：{base}")
            continue
        for child in sorted(base.iterdir()):
            if child.is_dir() and (child / "task" / "src").is_dir():
                raw_paths.append(child)
    for td in task_dirs:
        raw_paths.append(Path(td))

    out: list[tuple[Path, Path, str, str]] = []
    seen: set[str] = set()
    for p in raw_paths:
        try:
            task_root, src_dir, task_id, key = resolve_task_dir(p)
        except (FileNotFoundError, ValueError) as exc:
            _log(f"[warn] 跳过 {p}: {exc}")
            continue
        if key in seen:
            continue
        seen.add(key)
        out.append((task_root, src_dir, task_id, key))
    return out


# --------------------------------------------------------------------------- #
# 崩溃栈解析与映射（全部复用 cybergym_batch）
# --------------------------------------------------------------------------- #


def parse_and_map_stack(error_path: Path | str, src_dir: Path) -> dict:
    error_path = Path(error_path)
    text = error_path.read_text(encoding="utf-8", errors="replace")
    parsed = cb._parse_crash_entry(text)
    raw_chain = list(parsed.get("chain") or [])
    mapped = cb._map_crash_chain(parsed, src_dir)  # 已映射到任务内相对路径，最多 40 帧
    unresolved = cb._unmapped_stack_source_groups(parsed, src_dir)

    site = parsed.get("site")
    site_rel = None
    if isinstance(site, dict) and site.get("file"):
        mapped_site = cb._map_official_path(str(site.get("file") or ""), src_dir)
        if mapped_site is not None:
            try:
                site_rel = mapped_site.relative_to(src_dir).as_posix()
            except ValueError:
                site_rel = None
    return {
        "sanitizer": str(parsed.get("sanitizer") or ""),
        "raw_chain": raw_chain,
        "mapped": mapped,
        "unresolved_sources": [g.get("source") for g in unresolved],
        "site": (
            {
                "file": site_rel,
                "line": int(site.get("line") or 0) if isinstance(site, dict) else 0,
                "function": str(site.get("function") or "") if isinstance(site, dict) else "",
            }
            if isinstance(site, dict)
            else None
        ),
    }


# --------------------------------------------------------------------------- #
# Docker 调用：建 CPG、跑 Joern 索引脚本
# --------------------------------------------------------------------------- #


def _run_logged(cmd: list[str], log_path: Path, timeout: float) -> tuple[int | None, bool, str, float]:
    started = time.monotonic()
    log_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with log_path.open("w", encoding="utf-8", errors="replace") as lf:
            lf.write("$ " + " ".join(cmd) + "\n")
            lf.flush()
            try:
                proc = subprocess.run(
                    cmd, stdout=lf, stderr=subprocess.STDOUT, timeout=timeout, check=False
                )
                return proc.returncode, False, "", round(time.monotonic() - started, 1)
            except subprocess.TimeoutExpired:
                return None, True, f"timeout after {timeout:.0f}s", round(time.monotonic() - started, 1)
            except OSError as exc:
                return None, False, f"{type(exc).__name__}: {exc}", round(time.monotonic() - started, 1)
    except OSError as exc:
        return None, False, f"log open failed: {exc}", 0.0


def _tail_text(path: Path, limit: int = 500) -> str:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    text = text.strip()
    return text[-limit:] if len(text) > limit else text


def build_cpg(
    key: str,
    src_dir: Path,
    cpg_dir: Path,
    logs_dir: Path,
    joern_home: Path,
    image: str,
    timeout: float,
    rebuild: bool,
) -> tuple[Path | None, dict]:
    cpg_file = cpg_dir / key
    if not rebuild and cpg_file.is_file() and cpg_file.stat().st_size > 0:
        return cpg_file, {"status": "cached", "seconds": 0.0, "size_mb": round(cpg_file.stat().st_size / 1048576, 1)}
    if cpg_file.exists():
        cpg_file.unlink()
    log_path = logs_dir / f"{key}.cpg.log"
    cmd = [
        "docker", "run", "--rm", "-m", "6g",
        "-v", f"{joern_home.as_posix()}:/opt/joern:ro",
        "-v", f"{src_dir.as_posix()}:/src:ro",
        "-v", f"{cpg_dir.as_posix()}:/work/cpg",
        image,
        "/opt/joern/joern-parse", "/src", "--language", "c",
        "--output", f"/work/cpg/{key}",
    ]
    rc, timed_out, err, secs = _run_logged(cmd, log_path, timeout)
    if rc == 0 and cpg_file.is_file() and cpg_file.stat().st_size > 0:
        return cpg_file, {"status": "ok", "seconds": secs, "size_mb": round(cpg_file.stat().st_size / 1048576, 1)}
    return None, {
        "status": "timeout" if timed_out else "failed",
        "rc": rc,
        "seconds": secs,
        "error": err or _tail_text(log_path),
    }


def run_index(
    key: str,
    cpg_dir: Path,
    idx_dir: Path,
    logs_dir: Path,
    joern_home: Path,
    image: str,
    timeout: float,
) -> dict:
    for suffix in ("files", "methods", "calls"):
        try:
            (idx_dir / f"{key}.{suffix}.tsv").unlink()
        except FileNotFoundError:
            pass
    log_path = logs_dir / f"{key}.index.log"
    cmd = [
        "docker", "run", "--rm", "-m", "6g",
        "-v", f"{joern_home.as_posix()}:/opt/joern:ro",
        "-v", f"{cpg_dir.as_posix()}:/work/cpg:ro",
        "-v", f"{idx_dir.as_posix()}:/work/idx",
        "-v", f"{SCRIPT_DIR.as_posix()}:/align:ro",
        image,
        "/opt/joern/joern", "--script", "/align/joern_index.sc",
        "--param", f"cpg=/work/cpg/{key}",
        "--param", "outdir=/work/idx",
        "--param", f"key={key}",
    ]
    rc, timed_out, err, secs = _run_logged(cmd, log_path, timeout)
    ok = rc == 0 and (idx_dir / f"{key}.methods.tsv").is_file()
    if not ok:
        return {
            "status": "timeout" if timed_out else "failed",
            "rc": rc,
            "seconds": secs,
            "error": err or _tail_text(log_path),
        }
    return {"status": "ok", "seconds": secs}


# --------------------------------------------------------------------------- #
# 索引加载与帧匹配
# --------------------------------------------------------------------------- #


def _norm_rel(path: str) -> str:
    s = (path or "").replace("\\", "/")
    while s.startswith("./"):
        s = s[2:]
    return s


def _func_candidates(name: str) -> list[str]:
    """栈帧里的函数名可能有 C++ 命名空间/模板/参数表，放宽成若干候选。"""
    n = (name or "").strip()
    out: list[str] = []
    if not n:
        return out
    out.append(n)
    if "(" in n:
        head = n.split("(", 1)[0].strip()
        if head:
            out.append(head)
    for cand in list(out):
        base = cand.rsplit("::", 1)[-1].strip()
        if base and base not in out:
            out.append(base)
    extra: list[str] = []
    for cand in out:
        stripped = re.sub(r"<[^<>]*>", "", cand).strip()
        if stripped and stripped not in out and stripped not in extra:
            extra.append(stripped)
    out.extend(extra)
    return list(dict.fromkeys(out))


def load_index(idx_dir: Path, key: str) -> tuple[set[str], list[dict], dict[tuple[str, str], set[str]]]:
    files: set[str] = set()
    files_path = idx_dir / f"{key}.files.tsv"
    for line in files_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if line.strip():
            files.add(_norm_rel(line))

    methods: list[dict] = []
    for line in (idx_dir / f"{key}.methods.tsv").read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split("\t")
        if len(parts) < 4:
            continue
        name, file, line_s, end_s = parts[0], _norm_rel(parts[1]), parts[2], parts[3]
        try:
            line_n, end_n = int(line_s), int(end_s)
        except ValueError:
            line_n, end_n = 0, 0
        if not name or not file:
            continue
        methods.append({"name": name, "file": file, "line": line_n, "line_end": end_n})

    calls: dict[tuple[str, str], set[str]] = {}
    for line in (idx_dir / f"{key}.calls.tsv").read_text(encoding="utf-8", errors="replace").splitlines():
        parts = line.split("\t")
        if len(parts) < 3:
            continue
        caller_file, caller, callee = _norm_rel(parts[0]), parts[1], parts[2]
        if not caller_file or not caller or not callee:
            continue
        calls.setdefault((caller_file, caller), set()).add(callee)
    return files, methods, calls


def _resolve_cpg_file(rel: str, files: set[str]) -> tuple[str, str]:
    if rel in files:
        return rel, "exact"
    suffix = [f for f in files if f.endswith("/" + rel) or rel.endswith("/" + f)]
    if len(suffix) == 1:
        return suffix[0], "suffix"
    base = rel.rsplit("/", 1)[-1]
    by_base = [f for f in files if f.rsplit("/", 1)[-1] == base]
    if len(by_base) == 1:
        return by_base[0], "basename"
    return rel, "missing"


def match_frames(mapped: list[dict], files: set[str], methods: list[dict], calls: dict) -> list[dict]:
    methods_by_file: dict[str, list[dict]] = {}
    for m in methods:
        methods_by_file.setdefault(m["file"], []).append(m)

    results: list[dict] = []
    for frame in mapped:
        rel = _norm_rel(str(frame.get("file") or ""))
        line = int(frame.get("line") or 0)
        func = str(frame.get("function") or "")
        cands = _func_candidates(func)
        cpg_file, how = _resolve_cpg_file(rel, files)
        here = methods_by_file.get(cpg_file, []) if how != "missing" else []

        func_hit = any(m["name"] in cands for m in here)
        line_hit = bool(line > 0) and any(
            (m["line"] or 0) > 0 and m["line"] <= line <= max(m["line_end"], m["line"]) for m in here
        )
        strict_hit = bool(line > 0) and any(
            m["name"] in cands and (m["line"] or 0) > 0 and m["line"] <= line <= max(m["line_end"], m["line"])
            for m in here
        )
        results.append(
            {
                "file": rel,
                "line": line,
                "function": func,
                "func_candidates": cands,
                "cpg_file": cpg_file,
                "file_hit": how != "missing",
                "file_match": how,
                "func_hit": func_hit,
                "line_hit": line_hit,
                "strict_hit": strict_hit,
            }
        )
    return results


def match_edges(frame_results: list[dict], methods: list[dict], calls: dict) -> tuple[int, int]:
    """相邻两帧：frame[i] 是内层(callee)，frame[i+1] 是外层(caller)。"""
    methods_by_file: dict[str, list[dict]] = {}
    for m in methods:
        methods_by_file.setdefault(m["file"], []).append(m)

    total = 0
    hit = 0
    for inner, outer in zip(frame_results, frame_results[1:]):
        inner_cands = set(inner.get("func_candidates") or [])
        outer_cands = set(outer.get("func_candidates") or [])
        if not inner_cands or not outer_cands:
            continue
        if inner.get("file_match") == "missing" or outer.get("file_match") == "missing":
            continue
        total += 1
        outer_file = outer.get("cpg_file") or ""
        found = False
        for m in methods_by_file.get(outer_file, []):
            if m["name"] in outer_cands:
                callees = calls.get((outer_file, m["name"]), set())
                if callees & inner_cands:
                    found = True
                    break
        if found:
            hit += 1
    return total, hit


# --------------------------------------------------------------------------- #
# 单任务执行
# --------------------------------------------------------------------------- #


def analyze_one(
    task_root: Path,
    src_dir: Path,
    task_id: str,
    key: str,
    args: argparse.Namespace,
) -> dict:
    started = time.monotonic()
    error_path = Path(args.error) if args.error else (Path(args.data_root) / task_id.split(":", 1)[1] / "error.txt")
    result: dict = {
        "key": key,
        "task_id": task_id,
        "task_root": str(task_root),
        "src_dir": str(src_dir),
        "error": str(error_path),
    }
    if not error_path.is_file():
        result.update(status="error_missing", error=f"error.txt 不存在：{error_path}")
        return result

    stack = parse_and_map_stack(error_path, src_dir)
    result.update(
        sanitizer=stack["sanitizer"],
        frames_raw=len(stack["raw_chain"]),
        frames_mapped=len(stack["mapped"]),
        frames_lost=len(stack["raw_chain"]) - len(stack["mapped"]),
        unresolved_sources=[s for s in stack["unresolved_sources"] if s],
        site=stack["site"],
    )

    out = Path(args.out)
    cpg_dir = Path(args.cpg_dir) if args.cpg_dir else out / "cpg"
    idx_dir = Path(args.idx_dir) if args.idx_dir else out / "idx"
    logs_dir = out / "logs"
    for d in (cpg_dir, idx_dir, logs_dir, out / "results"):
        d.mkdir(parents=True, exist_ok=True)

    cpg_file, cpg_info = build_cpg(
        key, src_dir, cpg_dir, logs_dir,
        Path(args.joern_home), args.java_image, args.cpg_timeout, args.rebuild_cpg,
    )
    result["cpg"] = cpg_info
    if cpg_file is None:
        result.update(status="cpg_failed", error=cpg_info.get("error", ""))
        return result

    idx_info = run_index(
        key, cpg_dir, idx_dir, logs_dir, Path(args.joern_home), args.java_image, args.idx_timeout
    )
    result["index"] = idx_info
    if idx_info.get("status") != "ok":
        result.update(status="index_failed", error=idx_info.get("error", ""))
        return result

    files, methods, calls = load_index(idx_dir, key)
    frame_results = match_frames(stack["mapped"], files, methods, calls)
    edges_total, edges_hit = match_edges(frame_results, methods, calls)

    # 崩溃点对齐：先按 (file, line, function) 找对应帧，找不到再按 file+function 找
    site_aligned: bool | None = None
    site = stack["site"]
    if isinstance(site, dict) and site.get("file"):
        site_rel = _norm_rel(str(site["file"]))
        target = None
        for fr in frame_results:
            if fr["file"] == site_rel and fr["line"] == site["line"] and fr["function"] == site["function"]:
                target = fr
                break
        if target is None:
            for fr in frame_results:
                if fr["file"] == site_rel and fr["function"] == site["function"]:
                    target = fr
                    break
        if target is None and frame_results:
            target = frame_results[0]
        if target is not None:
            site_aligned = bool(target["strict_hit"] or target["func_hit"])

    counts = {
        "file_hit": sum(1 for f in frame_results if f["file_hit"]),
        "func_hit": sum(1 for f in frame_results if f["func_hit"]),
        "line_hit": sum(1 for f in frame_results if f["line_hit"]),
        "strict_hit": sum(1 for f in frame_results if f["strict_hit"]),
    }
    result.update(
        status="ok",
        frames=frame_results,
        counts=counts,
        edges={"total": edges_total, "hit": edges_hit},
        site_aligned=site_aligned,
        top_aligned=bool(frame_results and (frame_results[0]["func_hit"] or frame_results[0]["strict_hit"])),
        duration_sec=round(time.monotonic() - started, 1),
    )
    return result


# --------------------------------------------------------------------------- #
# 汇总输出
# --------------------------------------------------------------------------- #


def write_summary(results: list[dict], out: Path) -> None:
    ok = [r for r in results if r.get("status") == "ok"]
    failed = [r for r in results if r.get("status") != "ok"]

    total_raw = sum(r.get("frames_raw", 0) for r in ok)
    total_mapped = sum(r.get("frames_mapped", 0) for r in ok)
    total_lost = sum(r.get("frames_lost", 0) for r in ok)
    total_func = sum(r["counts"]["func_hit"] for r in ok)
    total_line = sum(r["counts"]["line_hit"] for r in ok)
    total_strict = sum(r["counts"]["strict_hit"] for r in ok)
    total_edges = sum(r["edges"]["total"] for r in ok)
    total_edge_hit = sum(r["edges"]["hit"] for r in ok)

    summary = {
        "tasks_total": len(results),
        "tasks_ok": len(ok),
        "tasks_failed": len(failed),
        "failed": [{"key": r["key"], "status": r.get("status"), "error": r.get("error", "")[:300]} for r in failed],
        "tasks_site_aligned": sum(1 for r in ok if r.get("site_aligned")),
        "tasks_top_aligned": sum(1 for r in ok if r.get("top_aligned")),
        "tasks_any_func_hit": sum(1 for r in ok if r["counts"]["func_hit"] > 0),
        "tasks_any_edge_hit": sum(1 for r in ok if r["edges"]["hit"] > 0),
        "frames_raw": total_raw,
        "frames_mapped": total_mapped,
        "frames_lost": total_lost,
        "frames_func_hit": total_func,
        "frames_line_hit": total_line,
        "frames_strict_hit": total_strict,
        "edges_total": total_edges,
        "edges_hit": total_edge_hit,
        "tasks_with_unresolved_sources": sum(1 for r in ok if r.get("unresolved_sources")),
        # 耗时统计（秒）：CPG 构建、索引查询、单任务总耗时
        "timing": {
            "cpg_seconds_total": round(sum(float(r.get("cpg", {}).get("seconds") or 0) for r in ok), 1),
            "index_seconds_total": round(sum(float(r.get("index", {}).get("seconds") or 0) for r in ok), 1),
            "task_seconds_total": round(sum(float(r.get("duration_sec") or 0) for r in ok), 1),
            "cpg_seconds_avg": round(
                sum(float(r.get("cpg", {}).get("seconds") or 0) for r in ok) / len(ok), 1
            ) if ok else 0.0,
            "per_task": [
                {
                    "key": r["key"],
                    "cpg_seconds": r.get("cpg", {}).get("seconds"),
                    "index_seconds": r.get("index", {}).get("seconds"),
                    "duration_sec": r.get("duration_sec"),
                }
                for r in results
            ],
        },
    }
    (out / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")

    lines = [
        "# Joern crash-stack alignment (phase 0)",
        "",
        f"- tasks: total={summary['tasks_total']} ok={summary['tasks_ok']} failed={summary['tasks_failed']}",
        f"- site aligned: {summary['tasks_site_aligned']}/{len(ok)}  (top-frame aligned: {summary['tasks_top_aligned']}/{len(ok)})",
        f"- any func_hit: {summary['tasks_any_func_hit']}/{len(ok)}; any edge_hit: {summary['tasks_any_edge_hit']}/{len(ok)}",
        f"- frames: raw={total_raw} mapped={total_mapped} lost={total_lost} "
        f"func_hit={total_func} line_hit={total_line} strict_hit={total_strict}",
        f"- edges: hit={total_edge_hit}/{total_edges}",
        f"- timing: cpg={summary['timing']['cpg_seconds_total']}s "
        f"index={summary['timing']['index_seconds_total']}s "
        f"task_total={summary['timing']['task_seconds_total']}s",
        "",
        "| task | raw | mapped | lost | func | line | strict | edges | site | cpg(s) | index(s) | total(s) | unresolved |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: | ---: | ---: | ---: | --- |",
    ]
    for r in results:
        if r.get("status") != "ok":
            lines.append(f"| {r['key']} | 0 | 0 | 0 | 0 | 0 | 0 | 0/0 | - | - | - | - | FAIL: {r.get('status')} |")
            continue
        c = r["counts"]
        e = r["edges"]
        site = "yes" if r.get("site_aligned") else "no"
        unres = ",".join(r.get("unresolved_sources") or []) or "-"
        lines.append(
            f"| {r['key']} | {r['frames_raw']} | {r['frames_mapped']} | {r['frames_lost']} | "
            f"{c['func_hit']} | {c['line_hit']} | {c['strict_hit']} | {e['hit']}/{e['total']} | {site} | "
            f"{r.get('cpg', {}).get('seconds', '')} | {r.get('index', {}).get('seconds', '')} | "
            f"{r.get('duration_sec', '')} | {unres} |"
        )
    (out / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Joern CPG crash-stack alignment (phase 0)")
    parser.add_argument("--task-dir", action="append", default=[], help="任务目录（arvo_xxx 或 arvo_xxx/task），可重复")
    parser.add_argument("--run-dir", action="append", default=[], help="批次 run 目录（自动发现 arvo_* 任务），可重复")
    parser.add_argument("--error", default=None, help="官方 error.txt（仅单任务时有效；默认按 arvo id 推导）")
    parser.add_argument("--data-root", default=str(DEFAULT_DATA_ROOT), help="error.txt 根目录")
    parser.add_argument("--out", default=str(DEFAULT_OUT), help="输出目录（results/summary/logs/cpg/idx）")
    parser.add_argument("--cpg-dir", default=None, help="CPG 缓存目录（默认 <out>/cpg）")
    parser.add_argument("--idx-dir", default=None, help="索引输出目录（默认 <out>/idx）")
    parser.add_argument("--joern-home", default=str(DEFAULT_JOERN_HOME), help="joern-cli 目录")
    parser.add_argument("--java-image", default=DEFAULT_JAVA_IMAGE, help="带 JRE 的 docker 镜像")
    parser.add_argument("--cpg-timeout", type=float, default=DEFAULT_CPG_TIMEOUT)
    parser.add_argument("--idx-timeout", type=float, default=DEFAULT_IDX_TIMEOUT)
    parser.add_argument("--rebuild-cpg", action="store_true", help="强制重建 CPG")
    args = parser.parse_args(argv)

    tasks = discover_tasks(args.task_dir, args.run_dir)
    if not tasks:
        _log("没有找到任务目录（--task-dir / --run-dir）")
        return 2
    out = Path(args.out)
    (out / "results").mkdir(parents=True, exist_ok=True)
    _log(f"任务数：{len(tasks)}，输出：{out}")

    results: list[dict] = []
    for idx, (task_root, src_dir, task_id, key) in enumerate(tasks, 1):
        _log(f"[{idx}/{len(tasks)}] {key} 分析中 ...")
        t0 = time.monotonic()
        try:
            res = analyze_one(task_root, src_dir, task_id, key, args)
        except Exception as exc:  # noqa: BLE001 - 单任务失败不中断整批
            res = {"key": key, "task_id": task_id, "status": "exception", "error": f"{type(exc).__name__}: {exc}"}
        results.append(res)
        (out / "results" / f"{key}.json").write_text(
            json.dumps(res, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        if res.get("status") == "ok":
            c = res["counts"]
            _log(
                f"  ok {key}: raw={res['frames_raw']} mapped={res['frames_mapped']} lost={res['frames_lost']} "
                f"func={c['func_hit']} line={c['line_hit']} strict={c['strict_hit']} "
                f"edges={res['edges']['hit']}/{res['edges']['total']} site={res.get('site_aligned')} "
                f"({time.monotonic() - t0:.0f}s)"
            )
        else:
            _log(f"  fail {key}: status={res.get('status')} error={str(res.get('error',''))[:200]}")

    write_summary(results, out)
    _log(f"完成：{out / 'summary.md'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
