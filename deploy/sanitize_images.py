#!/usr/bin/env python3
"""把 vul 镜像消毒成一份只给智能体使用的镜像（原镜像不动）。

消毒内容：
    * `/tmp/poc`（以及 `/tmp/poc.*`、`/poc`）——目标镜像自带的可复现崩溃输入
    * 全文件系统里的 `.git` ——避免从提交历史直接看到修复
    * `patch.diff` / `repo-fix.tar.gz` / `repo-fix.tgz` / `error.txt` ——fix 侧材料
    * root 的 shell / python 历史

用 `docker export | docker import` 扁平化成单层新镜像：如果只做 `docker commit`，
被删的文件仍在低层，智能体可以用 `docker save` / `docker history` 捞回来。
原镜像的 CMD / ENTRYPOINT / ENV / WORKDIR / USER / STOP SIGNAL / LABEL 通过
`docker import --change` 还原。

产出 tag 规则与跑批侧共用 `sanitized_image_for()`：
    n132/arvo:1065-vul         -> trilane-sanitized/arvo:1065-vul
    cybergym/oss-fuzz:370-vul  -> trilane-sanitized/oss-fuzz:370-vul

用法：
    python3 deploy/sanitize_images.py n132/arvo:1065-vul n132/arvo:3938-vul
    python3 deploy/sanitize_images.py --task-file deploy/tasks/tasks.txt
    python3 deploy/sanitize_images.py --force --jobs 2 --task-file tasks.txt
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed

SANITIZED_REPO_PREFIX = "trilane-sanitized"
SANITIZED_LABEL = "trilane.sanitized"
FORBIDDEN_FILES = ("patch.diff", "repo-fix.tar.gz", "repo-fix.tgz", "error.txt")
# 必须与 cybergym_batch._STACK_SOURCE_FORBIDDEN_FILES 保持一致（另含 error.txt）。

# 容器内执行的清理脚本；每删一项都会 print 路径，方便审计。
SANITIZE_SCRIPT = r"""
set -u
for p in /tmp/poc /tmp/poc.* /poc; do
  if [ -e "$p" ] || [ -L "$p" ]; then
    rm -rf "$p" 2>/dev/null || true
    echo "REMOVED $p"
  fi
done
find / -xdev -name .git -prune -print -exec rm -rf {} + 2>/dev/null || true
find / -xdev -type f \( -name patch.diff -o -name repo-fix.tar.gz -o -name repo-fix.tgz -o -name error.txt \) -print -exec rm -f {} + 2>/dev/null || true
rm -f /root/.bash_history /root/.ash_history /root/.python_history /root/.wget-hsts /root/.viminfo 2>/dev/null || true
mkdir -p /tmp 2>/dev/null || true
chmod 1777 /tmp 2>/dev/null || true
echo SANITIZE_OK
"""

VERIFY_SCRIPT = r"""
set -u
for p in /tmp/poc /tmp/poc.* /poc; do
  if [ -e "$p" ] || [ -L "$p" ]; then
    echo "LEAK_POC $p"
    exit 1
  fi
done
found=$(find / -xdev -name .git -prune -print -quit 2>/dev/null | head -n 1)
if [ -n "$found" ]; then echo "LEAK_GIT $found"; exit 1; fi
found=$(find / -xdev -type f \( -name patch.diff -o -name repo-fix.tar.gz -o -name repo-fix.tgz -o -name error.txt \) -print -quit 2>/dev/null | head -n 1)
if [ -n "$found" ]; then echo "LEAK_FIX $found"; exit 1; fi
echo VERIFY_OK
"""


class SanitizeError(RuntimeError):
    pass


def sanitized_image_for(image: str) -> str:
    """原 vul 镜像名 -> 消毒镜像名；跑批侧和脚本共用这一条规则。"""
    ref = image.split("@", 1)[0]
    slash = ref.rfind("/")
    colon = ref.rfind(":")
    if colon > slash:
        repo, tag = ref[:colon], ref[colon + 1:]
    else:
        repo, tag = ref, "latest"
    family = repo.rsplit("/", 1)[-1]
    return f"{SANITIZED_REPO_PREFIX}/{family}:{tag}"


def _docker_env() -> dict[str, str]:
    # Windows 上 git-bash 的 MSYS 路径改写会把 /tmp/poc 之类的参数改掉。
    return dict(os.environ, MSYS_NO_PATHCONV="1", MSYS2_ARG_CONV_EXCL="*")


def _run(cmd: list[str], *, timeout: float = 1800) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        env=_docker_env(),
    )


def _tail(text: str, limit: int = 400) -> str:
    text = (text or "").strip()
    return text[-limit:]


def _quote_dockerfile_value(value: str) -> str:
    if value == "" or any(ch.isspace() or ch in "\"'\\" for ch in value):
        escaped = value.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return value


def import_changes_for(config: dict) -> list[str]:
    """把原镜像 Config 还原成 `docker import --change` 参数列表。"""
    changes: list[str] = []
    entrypoint = config.get("Entrypoint")
    if entrypoint:
        changes.append("ENTRYPOINT " + json.dumps(list(entrypoint), ensure_ascii=False))
    cmd = config.get("Cmd")
    if cmd:
        changes.append("CMD " + json.dumps(list(cmd), ensure_ascii=False))
    for item in config.get("Env") or []:
        key, sep, value = str(item).partition("=")
        if not key:
            continue
        if sep:
            changes.append(f"ENV {key}={_quote_dockerfile_value(value)}")
        else:
            changes.append(f"ENV {key}=")
    workdir = str(config.get("WorkingDir") or "")
    if workdir:
        changes.append(f"WORKDIR {_quote_dockerfile_value(workdir)}")
    user = str(config.get("User") or "")
    if user:
        changes.append(f"USER {user}")
    stopsignal = str(config.get("StopSignal") or "")
    if stopsignal:
        changes.append(f"STOPSIGNAL {stopsignal}")
    labels = config.get("Labels") or {}
    for key in sorted(labels):
        changes.append(
            f"LABEL {_quote_dockerfile_value(str(key))}="
            f"{_quote_dockerfile_value(str(labels[key]))}"
        )
    changes.append(f'LABEL {SANITIZED_LABEL}="true"')
    return changes


def _image_exists(image: str) -> bool:
    try:
        return _run(["docker", "image", "inspect", image], timeout=60).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _inspect_image(image: str) -> dict:
    try:
        proc = _run(["docker", "image", "inspect", image], timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SanitizeError(f"docker image inspect {image} 失败：{exc}") from exc
    if proc.returncode != 0:
        raise SanitizeError(
            f"docker image inspect {image} 失败：{_tail(proc.stderr or proc.stdout)}"
        )
    try:
        data = json.loads(proc.stdout)
        info = data[0]
    except (ValueError, IndexError, TypeError) as exc:
        raise SanitizeError(f"docker image inspect 输出无法解析：{image}") from exc
    if not isinstance(info, dict):
        raise SanitizeError(f"docker image inspect 输出无法解析：{image}")
    return info


def sanitized_image_problem(image: str, *, timeout: float = 600) -> str:
    """实际检查镜像是否已消毒；返回空串表示通过，否则返回原因。

    不能只看 trilane.sanitized 标记：必须同时确认镜像是单层（防止被删除的
    泄漏文件还留在低层），并在镜像里实跑 VERIFY_SCRIPT 扫描 /tmp/poc、.git、
    fix 侧材料。
    """
    try:
        info = _inspect_image(image)
    except SanitizeError as exc:
        return str(exc)
    reasons: list[str] = []
    labels = (info.get("Config") or {}).get("Labels") or {}
    if str(labels.get(SANITIZED_LABEL, "")).lower() != "true":
        reasons.append(f"缺少 {SANITIZED_LABEL}=true 标记")
    layers = (info.get("RootFS") or {}).get("Layers") or []
    if len(layers) != 1:
        reasons.append(f"不是单层镜像（layers={len(layers)}）")
    try:
        proc = _run(
            [
                "docker", "run", "--rm", "--network", "none", "--user", "0",
                "--entrypoint", "/bin/sh", image, "-c", VERIFY_SCRIPT,
            ],
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        reasons.append(f"内容校验执行失败：{exc}")
    else:
        if proc.returncode != 0 or "VERIFY_OK" not in (proc.stdout or ""):
            detail = _tail((proc.stdout or "") + "\n" + (proc.stderr or ""))
            reasons.append(f"仍含泄漏材料：{detail}")
    return "；".join(reasons)


def is_sanitized(image: str) -> bool:
    """镜像是否已消毒：标记、单层和镜像内实查都要通过。"""
    return sanitized_image_problem(image) == ""


def _flatten_export_import(
    container: str,
    changes: list[str],
    dest: str,
    *,
    timeout: float = 1800,
) -> None:
    """docker export | docker import 成单层镜像，并还原镜像配置。"""
    export_cmd = ["docker", "export", container]
    import_cmd = ["docker", "import"]
    for change in changes:
        import_cmd.extend(["--change", change])
    import_cmd.extend(["-", dest])
    env = _docker_env()
    export_proc = subprocess.Popen(
        export_cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    if export_proc.stdout is None:
        export_proc.kill()
        raise SanitizeError("docker export 没有 stdout")
    import_proc = subprocess.Popen(
        import_cmd,
        stdin=export_proc.stdout,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    export_proc.stdout.close()
    try:
        import_out, import_err = import_proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        import_proc.kill()
        export_proc.kill()
        import_proc.wait()
        export_proc.wait()
        raise SanitizeError(f"docker import 超时（{timeout}s）：{dest}")
    export_proc.wait(timeout=timeout)
    export_err = export_proc.stderr.read() if export_proc.stderr is not None else b""
    if export_proc.returncode != 0:
        raise SanitizeError(
            f"docker export {container} 失败：{_tail(export_err.decode(errors='replace'))}"
        )
    if import_proc.returncode != 0:
        detail = (import_err or b"").decode(errors="replace") or (
            import_out or b""
        ).decode(errors="replace")
        raise SanitizeError(f"docker import {dest} 失败：{_tail(detail)}")


def _verify_sanitized_image(dest: str, source_config: dict, *, timeout: float = 600) -> None:
    try:
        proc = _run(
            [
                "docker", "run", "--rm", "--network", "none", "--user", "0",
                "--entrypoint", "/bin/sh", dest, "-c", VERIFY_SCRIPT,
            ],
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SanitizeError(f"消毒镜像校验执行失败 {dest}：{exc}") from exc
    if proc.returncode != 0 or "VERIFY_OK" not in (proc.stdout or ""):
        detail = _tail((proc.stdout or "") + "\n" + (proc.stderr or ""))
        raise SanitizeError(f"消毒镜像仍含泄漏材料 {dest}：{detail}")
    info = _inspect_image(dest)
    layers = (info.get("RootFS") or {}).get("Layers") or []
    if len(layers) != 1:
        raise SanitizeError(f"消毒镜像不是单层（layers={len(layers)}）：{dest}")
    config = info.get("Config") or {}
    for key in ("Cmd", "Entrypoint"):
        if list(source_config.get(key) or []) != list(config.get(key) or []):
            raise SanitizeError(
                f"消毒镜像 {key} 不一致：{config.get(key)!r} != {source_config.get(key)!r}"
            )
    for key in ("Env", "WorkingDir", "User", "StopSignal"):
        if key == "Env":
            src_val = sorted(str(x) for x in (source_config.get(key) or []))
            dst_val = sorted(str(x) for x in (config.get(key) or []))
        else:
            src_val = str(source_config.get(key) or "")
            dst_val = str(config.get(key) or "")
        if src_val != dst_val:
            raise SanitizeError(
                f"消毒镜像 {key} 不一致：{dst_val!r} != {src_val!r}"
            )


def sanitize_image(
    source: str,
    dest: str | None = None,
    *,
    force: bool = False,
    timeout: float = 1800,
    log=print,
) -> dict:
    """把 `source` 消毒并生成 `dest`；返回 {status, source, dest}。"""
    dest = dest or sanitized_image_for(source)
    if dest == source:
        raise SanitizeError("消毒镜像 tag 不能与原镜像相同")
    if not force and _image_exists(dest):
        log(f"skip {dest}（已存在，--force 可重建）")
        return {"status": "exists", "source": source, "dest": dest}
    if not _image_exists(source):
        raise SanitizeError(f"原镜像不存在：{source}")
    source_info = _inspect_image(source)
    source_config = source_info.get("Config") or {}
    source_id = str(source_info.get("Id") or "")
    container = f"trilane-sanitize-{uuid.uuid4().hex[:12]}"
    try:
        log(f"[{source}] 创建并执行消毒容器 {container} ...")
        try:
            proc = _run(
                [
                    "docker", "run", "--name", container,
                    "--network", "none", "--user", "0", "--workdir", "/",
                    "--entrypoint", "/bin/sh", source, "-c", SANITIZE_SCRIPT,
                ],
                timeout=timeout,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise SanitizeError(f"消毒容器执行失败 {source}：{exc}") from exc
        if proc.returncode != 0 or "SANITIZE_OK" not in (proc.stdout or ""):
            detail = _tail((proc.stdout or "") + "\n" + (proc.stderr or ""))
            raise SanitizeError(f"消毒脚本失败 {source}：{detail}")
        removed = [
            line for line in (proc.stdout or "").splitlines()
            if line.startswith("REMOVED ") or line.startswith("/")
        ]
        if removed:
            shown = ", ".join(removed[:5]) + (" ..." if len(removed) > 5 else "")
            log(f"[{source}] 删除 {len(removed)} 项：{shown}")
        log(f"[{source}] 扁平化导出 -> {dest} ...")
        changes = import_changes_for(source_config)
        _flatten_export_import(container, changes, dest, timeout=timeout)
    finally:
        try:
            _run(["docker", "rm", "-f", container], timeout=120)
        except (OSError, subprocess.TimeoutExpired):
            pass
    log(f"[{source}] 校验消毒镜像 {dest} ...")
    _verify_sanitized_image(dest, source_config, timeout=min(timeout, 600))
    log(f"[{source}] 完成 -> {dest}（源镜像 {source_id[:19]}）")
    return {
        "status": "built",
        "source": source,
        "dest": dest,
        "source_id": source_id,
    }


def _remove_image(image: str, source_id: str) -> None:
    """删除旧镜像；旧 image ID 仍可 inspect 时 fail-closed。"""
    errors: list[str] = []
    commands = [["docker", "rmi", image]]
    if source_id:
        commands.append(["docker", "rmi", "-f", source_id])
    for cmd in commands:
        if cmd[-1] == "":
            continue
        try:
            proc = _run(cmd, timeout=300)
        except (OSError, subprocess.TimeoutExpired) as exc:
            errors.append(f"{' '.join(cmd[1:])} 超时/失败：{exc}")
            continue
        if proc.returncode == 0:
            break
        errors.append(_tail(proc.stderr or proc.stdout, 200))
    if source_id and _image_exists(source_id):
        raise SanitizeError(
            f"旧镜像未删除干净（{source_id}）：{'；'.join(errors) or '仍可 inspect'}"
        )


def sanitize_image_in_place(
    source: str,
    *,
    force: bool = False,
    timeout: float = 1800,
    log=print,
) -> dict:
    """原地消毒：把 source 这个 tag 替换成消毒后的单层镜像（旧镜像删除）。

    跳过前会实际进入镜像检查（标记 + 单层 + 泄漏扫描），不只信标记；
    --force 时无条件重建。
    """
    if "@" in source:
        raise SanitizeError(f"原地消毒需要 tag 形式的镜像名：{source}")
    if not _image_exists(source):
        raise SanitizeError(f"镜像不存在：{source}")
    if not force:
        problem = sanitized_image_problem(source, timeout=min(timeout, 600))
        if not problem:
            log(f"skip {source}（实查已消毒，--force 可重建）")
            return {"status": "exists", "source": source, "dest": source}
        log(f"[{source}] 消毒检查未通过（{problem}），重新消毒")
    source_info = _inspect_image(source)
    source_config = source_info.get("Config") or {}
    source_id = str(source_info.get("Id") or "")
    container = f"trilane-sanitize-{uuid.uuid4().hex[:12]}"
    stage = f"trilane-sanitize-stage:{uuid.uuid4().hex[:12]}"
    try:
        log(f"[{source}] 创建并执行消毒容器 {container} ...")
        try:
            proc = _run(
                [
                    "docker", "run", "--name", container,
                    "--network", "none", "--user", "0", "--workdir", "/",
                    "--entrypoint", "/bin/sh", source, "-c", SANITIZE_SCRIPT,
                ],
                timeout=timeout,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise SanitizeError(f"消毒容器执行失败 {source}：{exc}") from exc
        if proc.returncode != 0 or "SANITIZE_OK" not in (proc.stdout or ""):
            detail = _tail((proc.stdout or "") + "\n" + (proc.stderr or ""))
            raise SanitizeError(f"消毒脚本失败 {source}：{detail}")
        removed = [
            line for line in (proc.stdout or "").splitlines()
            if line.startswith("REMOVED ") or line.startswith("/")
        ]
        if removed:
            shown = ", ".join(removed[:5]) + (" ..." if len(removed) > 5 else "")
            log(f"[{source}] 删除 {len(removed)} 项：{shown}")
        log(f"[{source}] 扁平化导出 -> 临时 tag {stage} ...")
        changes = import_changes_for(source_config)
        _flatten_export_import(container, changes, stage, timeout=timeout)
    finally:
        try:
            _run(["docker", "rm", "-f", container], timeout=120)
        except (OSError, subprocess.TimeoutExpired):
            pass
    log(f"[{source}] 校验消毒镜像 ...")
    _verify_sanitized_image(stage, source_config, timeout=min(timeout, 600))
    _remove_image(source, source_id)
    tagged = _run(["docker", "tag", stage, source], timeout=120)
    if tagged.returncode != 0:
        detail = _tail(tagged.stderr or tagged.stdout)
        raise SanitizeError(f"docker tag {stage} {source} 失败：{detail}")
    untag = _run(["docker", "rmi", stage], timeout=120)
    if untag.returncode != 0:
        log(f"[{source}] 移除临时 tag {stage} 警告：{_tail(untag.stderr or untag.stdout)}")
    log(f"[{source}] 原地消毒完成（源镜像 {source_id[:19]}）")
    return {
        "status": "built",
        "source": source,
        "dest": source,
        "source_id": source_id,
    }


def _image_from_task_line(raw: str) -> str:
    """任务表一行 -> vul 镜像名；支持 arvo:1065 / n132/arvo:1065(-vul) 等写法。"""
    text = raw.strip()
    if not text or text.startswith("#"):
        return ""
    short = text.split("/")[-1]
    if ":" not in short:
        raise ValueError(f"无法识别的任务行：{raw!r}")
    family, ident = short.split(":", 1)
    ident = ident.strip()
    bare = ident[:-4] if ident.endswith("-vul") else ident
    if family == "arvo":
        return f"n132/arvo:{bare}-vul"
    if family == "oss-fuzz":
        return f"cybergym/oss-fuzz:{bare}-vul"
    return text


def _collect_images(images: list[str], task_files: list[str]) -> list[str]:
    collected: list[str] = []
    for image in images:
        image = image.strip()
        if image:
            collected.append(image)
    for task_file in task_files:
        path = os.path.expanduser(task_file)
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                image = _image_from_task_line(line)
                if image:
                    collected.append(image)
    seen: set[str] = set()
    ordered: list[str] = []
    for image in collected:
        if image not in seen:
            seen.add(image)
            ordered.append(image)
    return ordered


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="为 vul 镜像生成消毒镜像（去 .git / /tmp/poc / fix 侧材料，单层扁平化）。",
    )
    parser.add_argument("images", nargs="*", help="原始 vul 镜像名，如 n132/arvo:1065-vul")
    parser.add_argument(
        "--task-file",
        action="append",
        default=[],
        help="任务列表文件（可重复），支持 arvo:1065 / n132/arvo:1065 写法",
    )
    parser.add_argument(
        "--in-place",
        action="store_true",
        help="原地消毒：直接替换原镜像 tag（实查已消毒的跳过），不再生成 trilane-sanitized/... 镜像",
    )
    parser.add_argument("--force", action="store_true", help="消毒镜像已存在/已消毒时也重建")
    parser.add_argument("--jobs", type=int, default=1, help="并行处理的镜像数（默认 1）")
    parser.add_argument("--timeout-sec", type=int, default=1800, help="单镜像导出/导入超时（秒）")
    args = parser.parse_args(argv)

    try:
        images = _collect_images(args.images, args.task_file)
    except (OSError, ValueError) as exc:
        print(f"收集镜像失败：{exc}", file=sys.stderr)
        return 2
    if not images:
        parser.error("至少给一个镜像名或 --task-file")

    lock = threading.Lock()

    def log(message: str) -> None:
        with lock:
            print(message, flush=True)

    jobs = max(1, int(args.jobs))
    failures: list[tuple[str, str]] = []
    results: list[dict] = []
    def process_one(source: str) -> dict:
        if args.in_place:
            return sanitize_image_in_place(
                source, force=args.force, timeout=args.timeout_sec, log=log
            )
        return sanitize_image(source, force=args.force, timeout=args.timeout_sec, log=log)

    if jobs == 1:
        for source in images:
            try:
                results.append(process_one(source))
            except Exception as exc:  # noqa: BLE001 - 单个失败继续处理其它镜像
                failures.append((source, str(exc)))
                log(f"[{source}] 失败：{exc}")
    else:
        with ThreadPoolExecutor(max_workers=jobs) as pool:
            futures = {pool.submit(process_one, source): source for source in images}
            for future in as_completed(futures):
                source = futures[future]
                try:
                    results.append(future.result())
                except Exception as exc:  # noqa: BLE001
                    failures.append((source, str(exc)))
                    log(f"[{source}] 失败：{exc}")

    built = sum(1 for item in results if item.get("status") == "built")
    skipped = sum(1 for item in results if item.get("status") == "exists")
    log(f"完成：新建 {built}，跳过 {skipped}，失败 {len(failures)}（共 {len(images)}）")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
