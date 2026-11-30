#!/usr/bin/env python3
"""把旧 OCR 缓存（v1，键含模型/配置）迁移成 v2（键只依赖 task_id）。

用法：
    python deploy/migrate_ocr_cache.py <源缓存根> <目标缓存根>

源缓存根应指向含 v1/ 子目录的那层（如 D:/CodeWork/trilane/ocr-cache）。
目标缓存根下会生成 v2/<slug>/<new-key>/。每个任务若有多条旧条目，
按 scan.meta.json 的 finished_at 取最新的一条；可用 --all 保留全部（后者
会互相覆盖同一路径，仅适合排查）。不会删除或修改源目录。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
from pathlib import Path

FORMAT_V1 = "v1"
FORMAT_V2 = "v2"
FILES = ("key.json", "scan.meta.json", "scan.json", "OCR_BRIEF.md")


def new_key(task_id: str) -> str:
    raw = json.dumps({"task_id": task_id}, sort_keys=True, ensure_ascii=False).encode()
    return hashlib.sha256(raw).hexdigest()


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("source", type=Path, help="旧缓存根（含 v1/）")
    ap.add_argument("target", type=Path, help="新缓存根（将生成 v2/）")
    ap.add_argument("--all", action="store_true", help="不按任务去重，逐条迁移")
    args = ap.parse_args()

    src_root = args.source / FORMAT_V1
    dst_root = args.target / FORMAT_V2
    if not src_root.is_dir():
        raise SystemExit(f"找不到旧缓存目录：{src_root}")

    entries = []
    for key_file in sorted(src_root.glob("*/*/key.json")):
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
        entries.append((task_id, meta.get("finished_at", ""), entry, data))

    if not args.all:
        best: dict[str, tuple[str, Path, dict]] = {}
        for task_id, finished, entry, data in entries:
            prev = best.get(task_id)
            if prev is None or finished > prev[0]:
                best[task_id] = (finished, entry, data)
        entries = [(tid, fin, ent, data) for tid, (fin, ent, data) in sorted(best.items())]

    migrated = 0
    for task_id, _finished, entry, data in entries:
        key = new_key(task_id)
        slug = entry.parent.name
        dst = dst_root / slug / key
        dst.mkdir(parents=True, exist_ok=True)
        for name in FILES:
            shutil.copy2(entry / name, dst / name)
        payload = {"task_id": task_id}
        (dst / "key.json").write_text(
            json.dumps({"cache_key": key, "inputs": payload}, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        meta_path = dst / "scan.meta.json"
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        meta["cache_key"] = key
        meta_path.write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        migrated += 1
        print(f"{task_id}: {entry.name[:12]} -> {key[:12]}")

    print(f"迁移完成：{migrated} 条 -> {dst_root}")


if __name__ == "__main__":
    main()
