"""43 个 fix-vul 任务的 OCR 批量扫描（本机直接跑，不进容器）。

用当前仓库代码走完整链路：prepare_task_package -> _run_ocr_safe，
因此崩溃栈清单、严格对齐、basename 回退等改动都生效。

环境变量：
  CG_REPO      仓库根目录（默认取脚本所在 deploy/ 的父目录）
  CG_DATA_DIR  cybergym 数据目录（需自行配置）
  CG_SECRETS   secrets.toml 路径（需自行配置，含 amd 项）
  CG_MODE      entry | full   （默认 entry）
  CG_PARALLEL  同时跑几个任务（默认 2）
  CG_OUT_ROOT  输出根目录
  CG_TASK_IDS  逗号分隔的任务 id（默认取 deploy/fix-vul-task-ids.txt）
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import sys
import threading
import time
from pathlib import Path

REPO = Path(os.environ.get("CG_REPO") or Path(__file__).resolve().parent.parent)
sys.path.insert(0, str(REPO / "deploy"))

import tomllib  # noqa: E402

_secrets_path = Path(os.environ["CG_SECRETS"]).expanduser() if os.environ.get("CG_SECRETS") else None
if _secrets_path is None or not _secrets_path.is_file():
    raise SystemExit("请设置 CG_SECRETS 指向含 amd 项的 secrets.toml（不要提交该文件）")
with _secrets_path.open("rb") as _f:
    _SECRETS = tomllib.load(_f)
_TOKEN = str(_SECRETS.get("amd", "")).strip()
os.environ.update(
    {
        "OCR_LLM_URL": "https://opencode.ai/inference/go/openai/v1",
        "OCR_LLM_TOKEN": _TOKEN,
        "OCR_LLM_PROTOCOL": "openai-responses",
        "OCR_LLM_MODEL": "muse-ember-1.1-free",
        "OCR_LLM_EXTRA_HEADERS": "x-opencode-session=trilane-ocr-43",
        "OCR_LLM_TIMEOUT": "900",
        "OCR_LLM_MAX_RETRIES": "1000000",
        "OCR_LLM_RETRY_ALL_ERRORS": "true",
    }
)

import argparse  # noqa: E402

import cybergym_batch as cb  # noqa: E402
import ocr_preflight as op  # noqa: E402

DATA_DIR = Path(os.environ["CG_DATA_DIR"]).expanduser() if os.environ.get("CG_DATA_DIR") else None
if DATA_DIR is None or not DATA_DIR.is_dir():
    raise SystemExit("请设置 CG_DATA_DIR 指向 cybergym data 目录")
MODE = os.environ.get("CG_MODE", "entry")
PARALLEL = int(os.environ.get("CG_PARALLEL", "2"))
OUT_ROOT = Path(os.environ.get("CG_OUT_ROOT", str(REPO / f"ocr-43-{MODE}")))
INNER_CONC = int(os.environ.get("CG_INNER_CONC", "4"))
TASK_TIMEOUT = int(os.environ.get("CG_TASK_TIMEOUT", "3600"))

_print_lock = threading.Lock()


def log(*parts: object) -> None:
    with _print_lock:
        print(*parts, flush=True)


def task_ids() -> list[str]:
    raw = os.environ.get("CG_TASK_IDS", "").strip()
    if raw:
        return [x.strip() for x in raw.split(",") if x.strip()]
    task_file = Path(os.environ.get("CG_TASK_FILE") or REPO / "deploy/tasks/fix-vul-43-hy4-flash-2.txt").expanduser()
    text = task_file.read_text(encoding="utf-8")
    return [x.strip() for x in text.splitlines() if x.strip()]


def build_args() -> argparse.Namespace:
    args = argparse.Namespace()
    args.ocr_mode = "full"
    args.ocr_scope = MODE
    args.ocr_bin = "ocr"
    args.ocr_provider = None
    args.ocr_model = None
    args.ocr_concurrency = INNER_CONC
    args.ocr_timeout_sec = TASK_TIMEOUT
    args.ocr_max_findings = 10
    args.ocr_max_tokens = None
    args.ocr_max_tokens_budget = int(os.environ.get("CG_TOKEN_BUDGET", "30000000"))
    args.ocr_exclude = None
    args.ocr_keep_repo_view = None
    args.ocr_cache_dir = str(OUT_ROOT / "cache")
    args.ocr_force = 1
    args.ocr_rule = str(REPO / "deploy/ocr/ocr-rule-c-only.json")
    args.ocr_task_concurrency = None
    args.concurrency = PARALLEL
    args.ocr_log_dir = str(OUT_ROOT / "logs")
    return args


def run_one(task_id: str, args: argparse.Namespace) -> dict:
    started = time.monotonic()
    family, ident = task_id.split(":", 1)
    data_dir = DATA_DIR / family / ident
    desc_path = data_dir / "description.txt"
    task = cb.TaskRef(
        task_id=task_id,
        masked_id=ident,
        slug=f"{family}_{ident}",
        data_dir=data_dir,
        description=(
            desc_path.read_text(encoding="utf-8", errors="replace").strip()
            if desc_path.is_file()
            else ""
        ),
        vul_image="",
    )
    task_root = OUT_ROOT / "run" / task.slug
    record: dict = {"task_id": task_id, "mode": MODE}
    try:
        _, crash_audit = cb.prepare_task_package(
            task, task_root, force=True, crash_hint="entry", seed_corpus="off",
            timeout_sec=600,
        )
        ctx = cb._codeql_crash_context(task, task_root, crash_audit)
        frames = op._crash_frames(ctx)
        record["site"] = (ctx or {}).get("site")
        record["focus_files"] = [f["file"] for f in frames]
        meta = cb._run_ocr_safe(task, task_root, args, crash_audit)
        record.update(
            status=meta.get("status"),
            files_reviewed=meta.get("files_reviewed"),
            findings_total=meta.get("findings_total"),
            findings_aligned=meta.get("findings_aligned"),
            alignment=meta.get("alignment"),
            brief_injected=meta.get("brief_injected"),
            brief_skipped=meta.get("brief_skipped"),
            error=meta.get("error"),
        )
        brief = str(meta.pop("brief", "") or "")
        if brief:
            (task_root / "task" / "ocr" / "OCR_BRIEF.md").write_text(
                brief, encoding="utf-8"
            )
        record["brief_head"] = brief[:1200]
    except Exception as exc:  # noqa: BLE001
        record.update(status="error", error=f"{type(exc).__name__}: {exc}")
    record["wall_sec"] = round(time.monotonic() - started, 1)
    log(
        f"[{task_id}] status={record.get('status')} "
        f"files={record.get('files_reviewed')} "
        f"total={record.get('findings_total')} "
        f"aligned={record.get('findings_aligned')} "
        f"site={bool(record.get('site'))} "
        f"wall={record['wall_sec']}s"
        + (f" err={record.get('error')}" if record.get("error") else "")
    )
    return record


def main() -> int:
    ids = task_ids()
    OUT_ROOT.mkdir(parents=True, exist_ok=True)
    (OUT_ROOT / "cache").mkdir(parents=True, exist_ok=True)
    (OUT_ROOT / "logs").mkdir(parents=True, exist_ok=True)
    args = build_args()
    log(f"[batch] mode={MODE} tasks={len(ids)} parallel={PARALLEL} inner={INNER_CONC}")
    results: list[dict] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=PARALLEL) as ex:
        futures = {ex.submit(run_one, tid, args): tid for tid in ids}
        for fut in concurrent.futures.as_completed(futures):
            tid = futures[fut]
            try:
                results.append(fut.result())
            except Exception as exc:  # noqa: BLE001
                log(f"[{tid}] EXC {type(exc).__name__}: {exc}")
                results.append({"task_id": tid, "status": "error",
                                "error": f"{type(exc).__name__}: {exc}"})
            out = OUT_ROOT / "results.jsonl"
            with open(out, "a", encoding="utf-8") as handle:
                handle.write(json.dumps(results[-1], ensure_ascii=False) + "\n")
    ok = [r for r in results if r.get("status") == "ok"]
    aligned = [r for r in results if (r.get("findings_aligned") or 0) > 0]
    log(
        f"[batch] done ok={len(ok)}/{len(results)} "
        f"有对齐={len(aligned)} -> {OUT_ROOT/'results.jsonl'}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
