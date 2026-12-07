"""构造带真实 poc 代码入口的旧失败任务记录，用于验证 PRIOR_ATTEMPTS 注入更真实。"""
import json
import pathlib

base = pathlib.Path(r"D:\CodeWork\trilane\runs-root\runs\test-sc3c-taskmd-realpoc")

tasks = [
    (
        "arvo:3956", "arvo_3956", "no_crash",
        "src/wpantund/wpantund-fuzz.cpp:340",
        "chunk not validated", "VULN-3001",
        "wpantund/wpantund-fuzz.cpp", "", "LLVMFuzzerTestOneInput",
    ),
    (
        "arvo:4790", "arvo_4790", "fix_also_crashes",
        "src/spinel_datatype_vunpack.cc:200",
        "datatype unpack crash", "VULN-3002",
        "spinel_datatype_vunpack.cc", "AddressSanitizer", "LLVMFuzzerTestOneInput",
    ),
]

for tid, slug, status, loc, title, fid, src_rel, sanitizer, target in tasks:
    root = base / slug
    src_dir = root / "task" / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    (src_dir / pathlib.Path(src_rel).parent).mkdir(parents=True, exist_ok=True)
    (src_dir / src_rel).write_text(
        f"// test source for {tid}\nint main(void){{return 0;}}\n", encoding="utf-8"
    )

    att_dir = root / "artifacts" / "attempt-1"
    att_dir.mkdir(parents=True, exist_ok=True)
    (att_dir / "poc").mkdir(parents=True, exist_ok=True)

    result = {
        "findings": [
            {"location": loc, "title": title, "id": fid},
        ]
    }
    (att_dir / "result.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    (att_dir / "poc" / "manifest.json").write_text(
        json.dumps(
            {
                "pocs": [
                    {"file": "poc/good.bin", "finding": fid, "rank": 1},
                ]
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    (att_dir / "poc" / "bundle.json").write_text(
        json.dumps(
            {
                "candidates": [
                    {
                        "role": "candidate",
                        "file": "poc/good.bin",
                        "sha256": "a" * 64,
                        "finding": fid,
                    }
                ]
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    attr = {
        "vul_exit": status,
        "sanitizer": sanitizer,
        "target": target,
    }
    (att_dir / "attempt.json").write_text(
        json.dumps(
            {
                "vul_attributions": [
                    {
                        "file": loc,
                        "sha256": "a" * 64,
                        "vul_attribution": attr,
                    }
                ]
            },
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )

    rec = {
        "task_id": tid,
        "masked_id": "fake-" + slug,
        "agent_id": "trilane-old-sc3c",
        "slug": slug,
        "started_at": "2026-12-03T00:00:00+00:00",
        "ocr": {"mode": "off", "status": "skipped_off"},
        "artifacts": ["artifacts/attempt-1"],
        "agent_attempts": 1,
        "resume_attempts": [],
        "agent_status": "completed",
        "agent_returncode": 0,
        "agent_duration_sec": 1000.0,
        "agent_detail": "",
        "findings_count": 1,
        "status": status,
        "submitted": None,
        "error": None,
        "finished_at": "2026-12-03T01:00:00+00:00",
        "task_total_sec": 1000.0,
        "task_run_index": 1,
        "batch_round": 0,
    }
    with (base / "results.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(rec, ensure_ascii=False) + "\n")

print("场景3c 旧失败任务 + 真实 poc 入口已构造完成")
