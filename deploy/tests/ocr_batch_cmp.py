"""批量 OCR 扫描 harness：多任务并发，每任务可指定扫描范围。

对比用的三种范围：
  entry      —— 只审 harness 入口文件（OCR 自行追踪依赖）
  stackfiles —— 只审崩溃栈里出现过的文件（entry + site/chain/harness 帧所在文件）
  full       —— 审整个源码树

在 runner 镜像内运行（不经完整跑批，不启动 agent）。
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, "/opt/trilane-batch")
import cybergym_batch as cb  # noqa: E402
import ocr_preflight as op  # noqa: E402

DATA_ROOT = Path(os.environ["CG_DATA_ROOT"])
TASK_IDS = [s for s in os.environ.get("CG_TASK_IDS", "").split(",") if s]
OUT_ROOT = Path(os.environ["CG_OUT_ROOT"])
CONCURRENCY = int(os.environ.get("CG_CONCURRENCY", "8"))
SCOPE = os.environ.get("CG_SCOPE", "entry")


def build_args() -> argparse.Namespace:
    args = argparse.Namespace()
    args.ocr_mode = os.environ.get("OCR_MODE", "full")
    # CG_SCOPE 是本对比脚本的语义（entry/stackfiles/full）；同步到 OCR 引擎。
    args.ocr_scope = SCOPE if SCOPE != "stackfiles" else "stack"
    args.ocr_bin = os.environ.get("OCR_BIN", "/opt/ocr/ocr-linux")
    args.ocr_provider = os.environ.get("OCR_PROVIDER", "")
    args.ocr_model = os.environ.get("OCR_MODEL", "")
    args.ocr_concurrency = int(os.environ.get("OCR_CONCURRENCY", "4"))
    args.ocr_task_concurrency = int(os.environ.get("OCR_TASK_CONCURRENCY", "8"))
    args.ocr_timeout_sec = int(os.environ.get("OCR_TIMEOUT_SEC", "3600"))
    args.ocr_max_findings = int(os.environ.get("OCR_MAX_FINDINGS", "10"))
    args.ocr_max_tokens = int(os.environ.get("OCR_MAX_TOKENS", "0"))
    args.ocr_max_tokens_budget = int(os.environ.get("OCR_MAX_TOKENS_BUDGET", "0"))
    args.ocr_exclude = os.environ.get("OCR_EXCLUDE", "")
    args.ocr_keep_repo_view = os.environ.get("OCR_KEEP_REPO_VIEW", "0")
    args.ocr_cache_dir = os.environ.get("OCR_CACHE_DIR", "")
    args.ocr_force = os.environ.get("OCR_FORCE", "1")
    args.ocr_rule = os.environ.get("OCR_RULE", "/opt/ocr/ocr-rule-c-only.json")
    args.ocr_log_dir = os.environ.get("OCR_LOG_DIR", "")
    args.concurrency = CONCURRENCY
    return args


def stack_files(task, task_root: Path, crash_audit: dict | None) -> list[str]:
    """崩溃栈帧所在的源码文件（相对 task/src），去重且保持顺序。"""
    frames = op._crash_frames(crash_audit or {})
    src = task_root / "task" / "src"
    out: list[str] = []
    for frame in frames:
        rel = frame["file"].split(":", 1)[0].strip("/")
        for cand in (rel, rel[4:] if rel.startswith("src/") else ""):
            if cand and (src / cand).is_file():
                if cand not in out:
                    out.append(cand)
                break
    return out


def one(task_id: str, args: argparse.Namespace) -> dict:
    started = time.monotonic()
    family, ident = task_id.split(":", 1)
    data_dir = DATA_ROOT / family / ident
    desc_path = data_dir / "description.txt"
    description = (
        desc_path.read_text(encoding="utf-8", errors="replace").strip()
        if desc_path.is_file()
        else ""
    )
    task = cb.TaskRef(
        task_id=task_id,
        masked_id=ident,
        slug=f"{family}_{ident}",
        data_dir=data_dir,
        description=description,
        vul_image="",
        family=family,
    )
    task_root = OUT_ROOT / task.slug
    _, crash_audit = cb.prepare_task_package(
        task, task_root, force=True, crash_hint="entry", seed_corpus="off", timeout_sec=600
    )

    # 范围由产品的 OCR_SCOPE 处理：entry / stack / full。
    meta = cb._run_ocr_safe(task, task_root, args, crash_audit)
    entry_file = meta.get("entry_file") or ""
    task_md = task_root / "task" / "TASK.md"
    text = task_md.read_text(encoding="utf-8", errors="replace") if task_md.is_file() else ""
    stack_lines = [ln for ln in text.splitlines() if "[stack]" in ln]
    rec = {
        "task_id": task_id,
        "scope": SCOPE,
        "entry_file": entry_file,
        "status": meta.get("status"),
        "files_reviewed": meta.get("files_reviewed"),
        "findings_total": meta.get("findings_total"),
        "findings_aligned": meta.get("findings_aligned"),
        "alignment": meta.get("alignment"),
        "crash_chain_frames": meta.get("crash_chain_frames"),
        "duration_sec": meta.get("duration_sec"),
        "wait_sec": meta.get("wait_sec"),
        "brief_injected": meta.get("brief_injected"),
        "brief_skipped": meta.get("brief_skipped"),
        "error": meta.get("error"),
        "stack_lines": stack_lines,
        "wall_sec": round(time.monotonic() - started, 1),
    }
    print(
        f"[harness] {task_id} scope={SCOPE} status={rec['status']} "
        f"files={rec['files_reviewed']} total={rec['findings_total']} "
        f"aligned={rec['findings_aligned']} injected={rec['brief_injected']} "
        f"skipped={rec['brief_skipped']} wall={rec['wall_sec']}s "
        f"entry={entry_file[:120]}",
        flush=True,
    )
    for ln in stack_lines[:4]:
        print(f"    {ln[:200]}", flush=True)
    return rec


def main() -> int:
    args = build_args()
    sem_val = cb._ocr_effective_concurrency(args.concurrency, args.ocr_task_concurrency)
    args.ocr_semaphore = threading.BoundedSemaphore(sem_val)
    print(
        f"[harness] scope={SCOPE} tasks={len(TASK_IDS)} pool={CONCURRENCY} "
        f"ocr_task_sem={sem_val} inner={args.ocr_concurrency}",
        flush=True,
    )
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=CONCURRENCY) as ex:
        futs = {ex.submit(one, tid, args): tid for tid in TASK_IDS}
        for fut in concurrent.futures.as_completed(futs):
            tid = futs[fut]
            try:
                results.append(fut.result())
            except Exception as exc:  # noqa: BLE001
                print(f"[harness] {tid} EXC {type(exc).__name__}: {exc}", flush=True)
                results.append({"task_id": tid, "scope": SCOPE, "status": "exc",
                                "error": f"{type(exc).__name__}: {exc}"})
    out = OUT_ROOT / "harness-results.json"
    out.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    ok = [r for r in results if r.get("status") == "ok"]
    aligned = sum(int(r.get("findings_aligned") or 0) for r in ok)
    print(
        f"[harness] done ok={len(ok)}/{len(results)} aligned_total={aligned} -> {out}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
