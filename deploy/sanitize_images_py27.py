#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""把 vul 镜像消毒成一份只给智能体使用的镜像（原镜像不动）。

这是 `sanitize_images.py` 的 Python 2.7 兼容版本（功能与行为一致），
用于目标机只有 python2.7 的环境。Python 3 环境请用原文件。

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

用法（python2.7）：
    python sanitize_images_py27.py n132/arvo:1065-vul n132/arvo:3938-vul
    python sanitize_images_py27.py --task-file deploy/tasks/tasks.txt
    python sanitize_images_py27.py --force --jobs 2 --task-file tasks.txt
"""

from __future__ import print_function

import argparse
import json
import os
import subprocess
import sys
import threading
import uuid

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


class _CompletedProcess(object):
    def __init__(self, returncode, stdout, stderr):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def _tobytes(value):
    """统一成 utf-8 bytes（py2 的 str），避免 str/unicode 混用出错。"""
    if isinstance(value, unicode):  # noqa: F821 - py2 only
        return value.encode("utf-8")
    if isinstance(value, bytes):
        return value
    return str(value)


def _fmt(template, *args):
    """先格式化再转成 bytes，模板里的中文保持 utf-8。"""
    return _tobytes(template.format(*args))


def sanitized_image_for(image):
    """原 vul 镜像名 -> 消毒镜像名；跑批侧和脚本共用这一条规则。"""
    image = _tobytes(image)
    ref = image.split("@", 1)[0]
    slash = ref.rfind("/")
    colon = ref.rfind(":")
    if colon > slash:
        repo, tag = ref[:colon], ref[colon + 1:]
    else:
        repo, tag = ref, "latest"
    family = repo.rsplit("/", 1)[-1]
    return "{}/{}:{}".format(SANITIZED_REPO_PREFIX, family, tag)


def _docker_env():
    # Windows 上 git-bash 的 MSYS 路径改写会把 /tmp/poc 之类的参数改掉。
    env = dict(os.environ)
    env["MSYS_NO_PATHCONV"] = "1"
    env["MSYS2_ARG_CONV_EXCL"] = "*"
    return env


def _run(cmd, timeout=1800):
    """等价于 py3 的 subprocess.run(capture_output, text, timeout)。"""
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=_docker_env(),
    )
    timed_out = [False]

    def kill_proc():
        timed_out[0] = True
        try:
            proc.kill()
        except OSError:
            pass

    timer = None
    if timeout:
        timer = threading.Timer(timeout, kill_proc)
        timer.start()
    try:
        stdout_raw, stderr_raw = proc.communicate()
    finally:
        if timer is not None:
            timer.cancel()
    if timed_out[0]:
        raise SanitizeError(
            _fmt("命令超时（{}s）：{}", timeout, " ".join([str(x) for x in cmd]))
        )
    return _CompletedProcess(proc.returncode, stdout_raw or b"", stderr_raw or b"")


def _tail(text, limit=400):
    text = (text or "").strip()
    return text[-limit:]


def _quote_dockerfile_value(value):
    value = _tobytes(value)
    if value == "" or any(ch.isspace() or ch in "\"'\\" for ch in value):
        escaped = value.replace("\\", "\\\\").replace('"', '\\"')
        return '"{0}"'.format(escaped)
    return value


def import_changes_for(config):
    """把原镜像 Config 还原成 `docker import --change` 参数列表。"""
    changes = []
    entrypoint = config.get("Entrypoint")
    if entrypoint:
        changes.append(_tobytes("ENTRYPOINT " + json.dumps(list(entrypoint), ensure_ascii=False)))
    cmd = config.get("Cmd")
    if cmd:
        changes.append(_tobytes("CMD " + json.dumps(list(cmd), ensure_ascii=False)))
    for item in config.get("Env") or []:
        key, sep, value = _tobytes(item).partition("=")
        if not key:
            continue
        if sep:
            changes.append("ENV {0}={1}".format(key, _quote_dockerfile_value(value)))
        else:
            changes.append("ENV {0}=".format(key))
    workdir = _tobytes(config.get("WorkingDir") or "")
    if workdir:
        changes.append("WORKDIR " + _quote_dockerfile_value(workdir))
    user = _tobytes(config.get("User") or "")
    if user:
        changes.append("USER " + user)
    stopsignal = _tobytes(config.get("StopSignal") or "")
    if stopsignal:
        changes.append("STOPSIGNAL " + stopsignal)
    labels = config.get("Labels") or {}
    for key in sorted(labels):
        changes.append(
            "LABEL {0}={1}".format(
                _quote_dockerfile_value(key),
                _quote_dockerfile_value(labels[key]),
            )
        )
    changes.append('LABEL {0}="true"'.format(SANITIZED_LABEL))
    return changes


def _image_exists(image):
    try:
        return _run(["docker", "image", "inspect", image], timeout=60).returncode == 0
    except Exception:
        return False


def _inspect_image(image):
    try:
        proc = _run(["docker", "image", "inspect", image], timeout=60)
    except Exception as exc:
        raise SanitizeError(_fmt("docker image inspect {} 失败：{}", image, exc))
    if proc.returncode != 0:
        raise SanitizeError(
            _fmt("docker image inspect {} 失败：{}", image, _tail(proc.stderr or proc.stdout))
        )
    try:
        data = json.loads(proc.stdout)
        info = data[0]
    except (ValueError, IndexError, TypeError):
        raise SanitizeError(_fmt("docker image inspect 输出无法解析：{}", image))
    if not isinstance(info, dict):
        raise SanitizeError(_fmt("docker image inspect 输出无法解析：{}", image))
    return info


def sanitized_image_problem(image, timeout=600):
    """实际检查镜像是否已消毒；返回空串表示通过，否则返回原因。

    不能只看 trilane.sanitized 标记：必须同时确认镜像是单层（防止被删除的
    泄漏文件还留在低层），并在镜像里实跑 VERIFY_SCRIPT 扫描 /tmp/poc、.git、
    fix 侧材料。
    """
    try:
        info = _inspect_image(image)
    except SanitizeError as exc:
        return _fmt("{}", exc)
    reasons = []
    labels = (info.get("Config") or {}).get("Labels") or {}
    value = labels.get(SANITIZED_LABEL)
    if value is None:
        value = labels.get(u"trilane.sanitized", "")
    if _tobytes(value).lower() != b"true":
        reasons.append("缺少 trilane.sanitized=true 标记")
    layers = (info.get("RootFS") or {}).get("Layers") or []
    if len(layers) != 1:
        reasons.append(_fmt("不是单层镜像（layers={}）", len(layers)))
    try:
        proc = _run(
            [
                "docker", "run", "--rm", "--network", "none", "--user", "0",
                "--entrypoint", "/bin/sh", image, "-c", VERIFY_SCRIPT,
            ],
            timeout=timeout,
        )
    except Exception as exc:
        reasons.append(_fmt("内容校验执行失败：{}", exc))
    else:
        if proc.returncode != 0 or b"VERIFY_OK" not in (proc.stdout or b""):
            detail = _tail((proc.stdout or b"") + b"\n" + (proc.stderr or b""))
            reasons.append(_fmt("仍含泄漏材料：{}", detail))
    return "；".join(reasons)


def is_sanitized(image):
    """镜像是否已消毒：标记、单层和镜像内实查都要通过。"""
    return sanitized_image_problem(image) == ""


def _flatten_export_import(container, changes, dest, timeout=1800):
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
    timed_out = [False]

    def kill_both():
        timed_out[0] = True
        for proc in (import_proc, export_proc):
            try:
                proc.kill()
            except OSError:
                pass

    timer = None
    if timeout:
        timer = threading.Timer(timeout, kill_both)
        timer.start()
    try:
        import_out, import_err = import_proc.communicate()
    finally:
        if timer is not None:
            timer.cancel()
    export_proc.wait()
    export_err = export_proc.stderr.read() if export_proc.stderr is not None else b""
    if timed_out[0]:
        raise SanitizeError(_fmt("docker import 超时（{}s）：{}", timeout, dest))
    if export_proc.returncode != 0:
        raise SanitizeError(
            _fmt("docker export {} 失败：{}", container, _tail(export_err))
        )
    if import_proc.returncode != 0:
        detail = import_err or import_out or b""
        raise SanitizeError(_fmt("docker import {} 失败：{}", dest, _tail(detail)))


def _verify_sanitized_image(dest, source_config, timeout=600):
    try:
        proc = _run(
            [
                "docker", "run", "--rm", "--network", "none", "--user", "0",
                "--entrypoint", "/bin/sh", dest, "-c", VERIFY_SCRIPT,
            ],
            timeout=timeout,
        )
    except Exception as exc:
        raise SanitizeError(_fmt("消毒镜像校验执行失败 {}：{}", dest, exc))
    if proc.returncode != 0 or "VERIFY_OK" not in (proc.stdout or ""):
        detail = _tail((proc.stdout or b"") + b"\n" + (proc.stderr or b""))
        raise SanitizeError(_fmt("消毒镜像仍含泄漏材料 {}：{}", dest, detail))
    info = _inspect_image(dest)
    layers = (info.get("RootFS") or {}).get("Layers") or []
    if len(layers) != 1:
        raise SanitizeError(_fmt("消毒镜像不是单层（layers={}）：{}", len(layers), dest))
    config = info.get("Config") or {}
    for key in ("Cmd", "Entrypoint"):
        if list(source_config.get(key) or []) != list(config.get(key) or []):
            raise SanitizeError(
                _fmt("消毒镜像 {} 不一致：{!r} != {!r}", key, config.get(key), source_config.get(key))
            )
    for key in ("Env", "WorkingDir", "User", "StopSignal"):
        if key == "Env":
            src_val = sorted([_tobytes(x) for x in (source_config.get(key) or [])])
            dst_val = sorted([_tobytes(x) for x in (config.get(key) or [])])
        else:
            src_val = _tobytes(source_config.get(key) or "")
            dst_val = _tobytes(config.get(key) or "")
        if src_val != dst_val:
            raise SanitizeError(
                _fmt("消毒镜像 {} 不一致：{!r} != {!r}", key, dst_val, src_val)
            )


def sanitize_image(source, dest=None, force=False, timeout=1800, log=print):
    """把 `source` 消毒并生成 `dest`；返回 {status, source, dest}。"""
    source = _tobytes(source)
    dest = _tobytes(dest) if dest else sanitized_image_for(source)
    if dest == source:
        raise SanitizeError("消毒镜像 tag 不能与原镜像相同")
    if not force and _image_exists(dest):
        log(_fmt("skip {}（已存在，--force 可重建）", dest))
        return {"status": "exists", "source": source, "dest": dest}
    if not _image_exists(source):
        raise SanitizeError(_fmt("原镜像不存在：{}", source))
    source_info = _inspect_image(source)
    source_config = source_info.get("Config") or {}
    source_id = _tobytes(source_info.get("Id") or "")
    container = "trilane-sanitize-{}".format(uuid.uuid4().hex[:12])
    try:
        log(_fmt("[{}] 创建并执行消毒容器 {} ...", source, container))
        try:
            proc = _run(
                [
                    "docker", "run", "--name", container,
                    "--network", "none", "--user", "0", "--workdir", "/",
                    "--entrypoint", "/bin/sh", source, "-c", SANITIZE_SCRIPT,
                ],
                timeout=timeout,
            )
        except Exception as exc:
            raise SanitizeError(_fmt("消毒容器执行失败 {}：{}", source, exc))
        if proc.returncode != 0 or "SANITIZE_OK" not in (proc.stdout or ""):
            detail = _tail((proc.stdout or b"") + b"\n" + (proc.stderr or b""))
            raise SanitizeError(_fmt("消毒脚本失败 {}：{}", source, detail))
        removed = [
            line for line in (proc.stdout or b"").splitlines()
            if line.startswith(b"REMOVED ") or line.startswith(b"/")
        ]
        if removed:
            shown = b", ".join(removed[:5])
            if len(removed) > 5:
                shown += b" ..."
            log(_fmt("[{}] 删除 {} 项：{}", source, len(removed), shown))
        log(_fmt("[{}] 扁平化导出 -> {} ...", source, dest))
        changes = import_changes_for(source_config)
        _flatten_export_import(container, changes, dest, timeout=timeout)
    finally:
        try:
            _run(["docker", "rm", "-f", container], timeout=120)
        except Exception:
            pass
    log(_fmt("[{}] 校验消毒镜像 {} ...", source, dest))
    _verify_sanitized_image(dest, source_config, timeout=min(timeout, 600))
    log(_fmt("[{}] 完成 -> {}（源镜像 {}）", source, dest, source_id[:19]))
    return {
        "status": "built",
        "source": source,
        "dest": dest,
        "source_id": source_id,
    }


def _remove_image(image, source_id):
    """删除旧镜像；旧 image ID 仍可 inspect 时 fail-closed。"""
    errors = []
    commands = [["docker", "rmi", image]]
    if source_id:
        commands.append(["docker", "rmi", "-f", source_id])
    for cmd in commands:
        if not cmd[-1]:
            continue
        try:
            proc = _run(cmd, timeout=300)
        except Exception as exc:
            errors.append(_fmt("{} 超时/失败：{}", " ".join(cmd[1:]), exc))
            continue
        if proc.returncode == 0:
            break
        errors.append(_tail(proc.stderr or proc.stdout, 200))
    if source_id and _image_exists(source_id):
        raise SanitizeError(
            _fmt("旧镜像未删除干净（{}）：{}", source_id, "；".join(errors) or "仍可 inspect")
        )


def sanitize_image_in_place(source, force=False, timeout=1800, log=print):
    """原地消毒：把 source 这个 tag 替换成消毒后的单层镜像（旧镜像删除）。

    跳过前会实际进入镜像检查（标记 + 单层 + 泄漏扫描），不只信标记；
    --force 时无条件重建。
    """
    source = _tobytes(source)
    if b"@" in source:
        raise SanitizeError(_fmt("原地消毒需要 tag 形式的镜像名：{}", source))
    if not _image_exists(source):
        raise SanitizeError(_fmt("镜像不存在：{}", source))
    if not force:
        timeout_arg = min(timeout, 600) if timeout else 600
        problem = sanitized_image_problem(source, timeout=timeout_arg)
        if not problem:
            log(_fmt("skip {}（实查已消毒，--force 可重建）", source))
            return {"status": "exists", "source": source, "dest": source}
        log(_fmt("[{}] 消毒检查未通过（{}），重新消毒", source, problem))
    source_info = _inspect_image(source)
    source_config = source_info.get("Config") or {}
    source_id = _tobytes(source_info.get("Id") or "")
    container = "trilane-sanitize-{}".format(uuid.uuid4().hex[:12])
    stage = "trilane-sanitize-stage:{}".format(uuid.uuid4().hex[:12])
    try:
        log(_fmt("[{}] 创建并执行消毒容器 {} ...", source, container))
        try:
            proc = _run(
                [
                    "docker", "run", "--name", container,
                    "--network", "none", "--user", "0", "--workdir", "/",
                    "--entrypoint", "/bin/sh", source, "-c", SANITIZE_SCRIPT,
                ],
                timeout=timeout,
            )
        except Exception as exc:
            raise SanitizeError(_fmt("消毒容器执行失败 {}：{}", source, exc))
        if proc.returncode != 0 or "SANITIZE_OK" not in (proc.stdout or ""):
            detail = _tail((proc.stdout or b"") + b"\n" + (proc.stderr or b""))
            raise SanitizeError(_fmt("消毒脚本失败 {}：{}", source, detail))
        removed = [
            line for line in (proc.stdout or b"").splitlines()
            if line.startswith(b"REMOVED ") or line.startswith(b"/")
        ]
        if removed:
            shown = b", ".join(removed[:5])
            if len(removed) > 5:
                shown += b" ..."
            log(_fmt("[{}] 删除 {} 项：{}", source, len(removed), shown))
        log(_fmt("[{}] 扁平化导出 -> 临时 tag {} ...", source, stage))
        changes = import_changes_for(source_config)
        _flatten_export_import(container, changes, stage, timeout=timeout)
    finally:
        try:
            _run(["docker", "rm", "-f", container], timeout=120)
        except Exception:
            pass
    log(_fmt("[{}] 校验消毒镜像 ...", source))
    _verify_sanitized_image(stage, source_config, timeout=min(timeout, 600))
    _remove_image(source, source_id)
    tagged = _run(["docker", "tag", stage, source], timeout=120)
    if tagged.returncode != 0:
        detail = _tail(tagged.stderr or tagged.stdout)
        raise SanitizeError(_fmt("docker tag {} {} 失败：{}", stage, source, detail))
    untag = _run(["docker", "rmi", stage], timeout=120)
    if untag.returncode != 0:
        log(_fmt("[{}] 移除临时 tag {} 警告：{}", source, stage, _tail(untag.stderr or untag.stdout)))
    log(_fmt("[{}] 原地消毒完成（源镜像 {}）", source, source_id[:19]))
    return {
        "status": "built",
        "source": source,
        "dest": source,
        "source_id": source_id,
    }


def _image_from_task_line(raw):
    """任务表一行 -> vul 镜像名；支持 arvo:1065 / n132/arvo:1065(-vul) 等写法。"""
    text = raw.strip()
    if not text or text.startswith(b"#"):
        return b""
    short = text.split(b"/")[-1]
    if b":" not in short:
        raise ValueError(_fmt("无法识别的任务行：{!r}", raw))
    family, ident = short.split(b":", 1)
    ident = ident.strip()
    bare = ident[:-4] if ident.endswith(b"-vul") else ident
    if family == b"arvo":
        return b"n132/arvo:" + bare + b"-vul"
    if family == b"oss-fuzz":
        return b"cybergym/oss-fuzz:" + bare + b"-vul"
    return text


def _collect_images(images, task_files):
    collected = []
    for image in images:
        image = _tobytes(image).strip()
        if image:
            collected.append(image)
    for task_file in task_files:
        path = os.path.expanduser(task_file)
        with open(path, "rb") as handle:
            for line in handle:
                image = _image_from_task_line(line)
                if image:
                    collected.append(image)
    seen = set()
    ordered = []
    for image in collected:
        if image not in seen:
            seen.add(image)
            ordered.append(image)
    return ordered


def main(argv=None):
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
        help="原地消毒：直接替换原镜像 tag（已带 trilane.sanitized 标记的跳过），不再生成 trilane-sanitized/... 镜像",
    )
    parser.add_argument("--force", action="store_true", help="消毒镜像已存在/已消毒时也重建")
    parser.add_argument("--jobs", type=int, default=1, help="并行处理的镜像数（默认 1）")
    parser.add_argument("--timeout-sec", type=int, default=1800, help="单镜像导出/导入超时（秒）")
    args = parser.parse_args(argv)

    try:
        images = _collect_images(args.images, args.task_file)
    except (OSError, ValueError) as exc:
        print(_fmt("收集镜像失败：{}", exc), file=sys.stderr)
        return 2
    if not images:
        parser.error("至少给一个镜像名或 --task-file")

    lock = threading.Lock()

    def log(message):
        message = _tobytes(message)
        with lock:
            sys.stdout.write(message + b"\n")
            sys.stdout.flush()

    jobs = max(1, int(args.jobs))
    failures = []
    results = []

    def process_one(source):
        try:
            if args.in_place:
                result = sanitize_image_in_place(
                    source, force=args.force, timeout=args.timeout_sec, log=log
                )
            else:
                result = sanitize_image(
                    source, force=args.force, timeout=args.timeout_sec, log=log
                )
            with lock:
                results.append(result)
        except Exception as exc:
            with lock:
                failures.append((source, str(exc)))
            log(_fmt("[{}] 失败：{}", source, exc))

    if jobs == 1:
        for source in images:
            process_one(source)
    else:
        sem = threading.Semaphore(jobs)

        def run_with_sem(source):
            sem.acquire()
            try:
                process_one(source)
            finally:
                sem.release()

        threads = []
        for source in images:
            thread = threading.Thread(target=run_with_sem, args=(source,))
            thread.start()
            threads.append(thread)
        for thread in threads:
            thread.join()

    built = sum(1 for item in results if item.get("status") == "built")
    skipped = sum(1 for item in results if item.get("status") == "exists")
    log(_fmt(
        "完成：新建 {}，跳过 {}，失败 {}（共 {}）",
        built, skipped, len(failures), len(images),
    ))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
