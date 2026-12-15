# OCR 真实 LLM 容器内测试 harness（不经完整跑批，不启动 agent）
# 在新镜像的 python 环境里运行：prepare_task_package -> _run_ocr_safe，
# 并发走 args.ocr_semaphore（构建脚本侧设置 OCR_TASK_CONCURRENCY）。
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

DATA_ROOT = Path(os.environ["CG_DATA_ROOT"])  # 容器内与宿主同路径
TASK_IDS = [s for s in os.environ.get("CG_TASK_IDS", "").split(",") if s]
OUT_ROOT = Path(os.environ["CG_OUT_ROOT"])
CONCURRENCY = int(os.environ.get("CG_CONCURRENCY", "3"))


def build_args() -> argparse.Namespace:
    args = argparse.Namespace()
    args.ocr_mode = os.environ.get("OCR_MODE", "full")
    args.ocr_scope = os.environ.get("OCR_SCOPE", "entry")
    args.ocr_bin = os.environ.get("OCR_BIN", "/opt/ocr/ocr-linux")
    args.ocr_provider = os.environ.get("OCR_PROVIDER", "")
    args.ocr_model = os.environ.get("OCR_MODEL", "")
    args.ocr_concurrency = int(os.environ.get("OCR_CONCURRENCY", "2"))
    args.ocr_task_concurrency = int(os.environ.get("OCR_TASK_CONCURRENCY", "2"))
    args.ocr_timeout_sec = int(os.environ.get("OCR_TIMEOUT_SEC", "1800"))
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


def one(task_id: str, args: argparse.Namespace) -> dict:
    started = time.monotonic()
    family, ident = task_id.split(":", 1)
    data_dir = DATA_ROOT / family / ident
    desc_path = data_dir / "description.txt"
    description = desc_path.read_text(encoding="utf-8", errors="replace").strip() if desc_path.is_file() else ""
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
    meta = cb._run_ocr_safe(task, task_root, args, crash_audit)
    task_md = task_root / "task" / "TASK.md"
    text = task_md.read_text(encoding="utf-8", errors="replace") if task_md.is_file() else ""
    injected = cb.OCR_BRIEF_BEGIN in text
    stack_lines = [ln for ln in text.splitlines() if "[stack]" in ln]
    print(
        f"[harness] {task_id} status={meta.get('status')} "
        f"aligned={meta.get('findings_aligned')} kept={meta.get('findings_kept')} "
        f"total={meta.get('findings_total')} cache_hit={meta.get('cache_hit')} "
        f"wait={meta.get('wait_sec')} brief_injected={meta.get('brief_injected')} "
        f"skipped={meta.get('brief_skipped')} has_block={injected} "
        f"stack_lines={len(stack_lines)} wall={round(time.monotonic()-started,1)}s",
        flush=True,
    )
    for ln in stack_lines[:12]:
        print(f"    {ln[:220]}", flush=True)
    return {"task_id": task_id, "meta": meta, "has_block": injected, "stack_lines": stack_lines}


def main() -> int:
    args = build_args()
    sem_val = cb._ocr_effective_concurrency(args.concurrency, args.ocr_task_concurrency)
    args.ocr_semaphore = threading.BoundedSemaphore(sem_val)
    print(f"[harness] tasks={TASK_IDS} pool={CONCURRENCY} ocr_task_sem={sem_val} inner={args.ocr_concurrency}", flush=True)
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=CONCURRENCY) as ex:
        futs = {ex.submit(one, tid, args): tid for tid in TASK_IDS}
        for fut in concurrent.futures.as_completed(futs):
            tid = futs[fut]
            try:
                results.append(fut.result())
            except Exception as exc:  # noqa: BLE001
                print(f"[harness] {tid} EXC {type(exc).__name__}: {exc}", flush=True)
                results.append({"task_id": tid, "error": f"{type(exc).__name__}: {exc}"})
    out = OUT_ROOT / "harness-results.json"
    out.write_text(json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8")
    ok = [r for r in results if (r.get("meta") or {}).get("status") == "ok"]
    print(f"[harness] done ok={len(ok)}/{len(results)} -> {out}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
