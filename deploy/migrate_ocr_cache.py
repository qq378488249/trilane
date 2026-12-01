#!/usr/bin/env python3
"""把旧 OCR 缓存（v1/v2）迁移成 task 格式（键=task_id+scope）。

用法：
    python deploy/migrate_ocr_cache.py <源缓存根> <目标缓存根>

源缓存根应指向含 v1/ 或 v2/ 子目录的那层（如 D:/CodeWork/trilane/ocr-cache）。
目标缓存根下会生成 task/<slug>/<new-key>/。每个 (task_id, scope) 若有多条
旧条目，按 scan.meta.json 的 finished_at 取最新的一条；可用 --all 保留全部
（后者会互相覆盖同一路径，仅适合排查）。不会删除或修改源目录。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
from pathlib import Path

OLD_FORMATS = ("v1", "v2")
NEW_FORMAT = "task"
FILES = ("key.json", "scan.meta.json", "scan.json", "OCR_BRIEF.md")


def new_key(task_id: str, scope: str) -> str:
    raw = json.dumps(
        {"scope": scope, "task_id": task_id}, sort_keys=True, ensure_ascii=False
    ).encode()
    return hashlib.sha256(raw).hexdigest()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("source", type=Path, help="旧缓存根（含 v1/ 或 v2/）")
    ap.add_argument("target", type=Path, help="新缓存根（将生成 task/）")
    ap.add_argument("--all", action="store_true", help="不按 (task_id, scope) 去重")
    args = ap.parse_args()

    roots = [args.source / fmt for fmt in OLD_FORMATS if (args.source / fmt).is_dir()]
    if not roots:
        raise SystemExit(f"找不到旧缓存目录（v1/ 或 v2/）：{args.source}")

    dst_root = args.target / NEW_FORMAT
    entries = []
    for root in roots:
        for key_file in sorted(root.glob("*/*/key.json")):
            try:
                data = json.loads(key_file.read_text(encoding="utf-8"))
                task_id = str(data["inputs"]["task_id"])
            except (OSError, ValueError, KeyError):
                continue
            entry = key_file.parent
            if not all((entry / name).is_file() for name in FILES):
                continue
            meta = {}
            try:
                meta = json.loads((entry / "scan.meta.json").read_text(encoding="utf-8"))
            except (OSError, ValueError):
                pass
            # v1/v2 的 scope 记录在 inputs 或 meta 里；缺失时按 full 处理。
            scope = str(data["inputs"].get("scope") or meta.get("scope") or "full")
            entries.append((task_id, scope, meta.get("finished_at", ""), entry))

    if not args.all:
        best: dict[tuple[str, str], tuple[str, Path]] = {}
        for task_id, scope, finished, entry in entries:
            prev = best.get((task_id, scope))
            if prev is None or finished > prev[0]:
                best[(task_id, scope)] = (finished, entry)
        entries = [(tid, scope, fin, ent) for (tid, scope), (fin, ent) in sorted(best.items())]

    migrated = 0
    for task_id, scope, _finished, entry in entries:
        key = new_key(task_id, scope)
        slug = entry.parent.name
        dst = dst_root / slug / key
        dst.mkdir(parents=True, exist_ok=True)
        for name in FILES:
            shutil.copy2(entry / name, dst / name)
        payload = {"task_id": task_id, "scope": scope}
        (dst / "key.json").write_text(
            json.dumps({"cache_key": key, "inputs": payload}, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        meta_path = dst / "scan.meta.json"
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        meta["cache_key"] = key
        meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        migrated += 1
        print(f"{task_id} [{scope}]: {entry.name[:12]} -> {key[:12]}")

    print(f"迁移完成：{migrated} 条 -> {dst_root}")


if __name__ == "__main__":
    main()
