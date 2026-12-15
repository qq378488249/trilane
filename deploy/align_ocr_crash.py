import json, os, re, collections

TASK_ROOT = os.environ["OCR_OUT_ROOT"]  # 例如 /path/to/ocr-scan-43/out
DATA_DIR = os.environ["CG_DATA_DIR"]    # 例如 /path/to/cybergym/data/arvo

# 1. Load completed OCR tasks
tasks = {}
for d in sorted(os.listdir(TASK_ROOT)):
    p = os.path.join(TASK_ROOT, d, "scan.json")
    if not os.path.isfile(p):
        continue
    try:
        j = json.load(open(p, encoding="utf-8"))
    except Exception:
        continue
    st = j.get("status")
    if st not in ("success", "completed_with_errors"):
        continue
    s = j.get("summary", {})
    tasks[d] = {
        "comments": j.get("comments", []),
        "files_reviewed": s.get("files_reviewed", 0),
        "tokens": s.get("total_tokens", 0),
        "budget_exceeded": s.get("budget_exceeded", False),
    }

# 2. Load official crash stacks from error.txt
def load_crash(tid):
    err = os.path.join(DATA_DIR, tid, "error.txt")
    if not os.path.exists(err):
        return None
    txt = open(err, encoding="utf-8", errors="replace").read()
    summary = re.search(r'SUMMARY: ([^\n]+)', txt)
    # Crash site frames: #N 0xADDR in FUNC /src/RELPATH:LINE:COL
    frames = re.findall(r'#\d+\s+0x[0-9a-f]+ in ([^\n]+?)\s+/src/([^\n:]+):(\d+):', txt)
    crash_files = []
    crash_lines = []
    crash_func = None
    for func, filep, line in frames:
        crash_files.append(filep)
        crash_lines.append(int(line))
        if crash_func is None:
            crash_func = func.strip()
    # UBSan style: file:LINE:COL inside a runtime error line
    loc = re.search(r'(?:runtime error:|AddressSanitizer:).*?([A-Za-z_][A-Za-z0-9_./-]+\.(?:c|cc|cpp|h|hxx|c\+\+)):(\d+):(\d+)', txt)
    return {
        "summary": summary.group(1) if summary else "",
        "crash_files": crash_files,
        "crash_lines": crash_lines,
        "crash_func": crash_func,
        "loc_match": (loc.group(1), int(loc.group(2))) if loc else None,
    }

crash_info = {}
for tid in tasks:
    ci = load_crash(tid)
    if ci:
        crash_info[tid] = ci

print(f"tasks with scan.json: {len(tasks)}, tasks with crash info: {len(crash_info)}")
print()

# 3. Alignment check per task
def sortkey(x):
    try:
        return (0, int(x))
    except Exception:
        return (1, x)

results = []
for tid in sorted(tasks, key=sortkey):
    info = crash_info.get(tid)
    comments = tasks[tid]["comments"]
    if not info:
        print(f"{tid:>15}: NO crash info, comments={len(comments)}")
        continue

    cf_basenames = [os.path.basename(f) for f in info["crash_files"]]

    file_match = False
    file_hits = []
    line_match = False
    line_hits = []
    func_match = False

    for c in comments:
        path = c.get("path", "") or ""
        line = c.get("start_line") or 0
        content = ((c.get("content", "") or "") + " " + (c.get("thinking", "") or "")).lower()

        for cf in cf_basenames:
            if path.endswith(cf) or cf in path:
                file_match = True
                file_hits.append((path, line))

        for i, cf in enumerate(info["crash_files"]):
            cb = os.path.basename(cf)
            if path.endswith(cb) or cb in path:
                for cl in info["crash_lines"]:
                    if abs(line - cl) <= 5:
                        line_match = True
                        line_hits.append((path, line, cl))

        if info["crash_func"] and info["crash_func"].lower() in content:
            func_match = True

    results.append({
        "tid": tid,
        "comments": len(comments),
        "crash_summary": info["summary"][:70],
        "crash_files": info["crash_files"][:2],
        "file_match": file_match,
        "line_match": line_match,
        "func_match": func_match,
        "file_hits": file_hits[:4],
        "line_hits": line_hits[:4],
        "budget_exceeded": tasks[tid]["budget_exceeded"],
        "files_reviewed": tasks[tid]["files_reviewed"],
        "tokens": tasks[tid]["tokens"],
    })

for r in results:
    flags = []
    if r["file_match"]:
        flags.append("FILE")
    if r["line_match"]:
        flags.append("LINE±5")
    if r["func_match"]:
        flags.append("FUNC")
    flag_str = "+".join(flags) if flags else "NONE"
    print(f"{r['tid']:>15}: align={flag_str:<12} comments={r['comments']:>3} files_rev={r['files_reviewed']:>5} budget={r['budget_exceeded']} crash={r['crash_summary'][:55]}")
    if r["file_hits"]:
        print(f"    file_hits: {r['file_hits']}")
    if r["line_hits"]:
        print(f"    line_hits: {r['line_hits']}")

print()
file_n = sum(1 for r in results if r["file_match"])
line_n = sum(1 for r in results if r["line_match"])
func_n = sum(1 for r in results if r["func_match"])
none_n = sum(1 for r in results if not (r["file_match"] or r["line_match"] or r["func_match"]))
print(f"TOTAL crash-annotated tasks: {len(results)}")
print(f"  file-level match: {file_n}/{len(results)} ({100*file_n/len(results):.0f}% )" if results else "")
print(f"  line-level (±5) match: {line_n}/{len(results)} ({100*line_n/len(results):.0f}% )" if results else "")
print(f"  func-name match: {func_n}/{len(results)} ({100*func_n/len(results):.0f}% )" if results else "")
print(f"  no match at all: {none_n}/{len(results)} ({100*none_n/len(results):.0f}% )" if results else "")
# token stats
toks = [r["tokens"] for r in results]
print(f"\nToken stats: total={sum(toks):,} avg={sum(toks)//len(toks):,} min={min(toks):,} max={max(toks):,}")
budget_hits = sum(1 for r in results if r["budget_exceeded"])
print(f"budget_exceeded: {budget_hits}/{len(results)}")
