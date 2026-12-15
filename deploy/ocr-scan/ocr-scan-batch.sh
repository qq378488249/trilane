#!/bin/bash
# 批量 OCR 扫描驱动：串行跑 fix-vul-task-ids.txt 里的任务（可排除指定 id）
# 用法: ./ocr-scan-batch.sh <ids_file> [exclude_id]
# 特性:
#   - 任务串行，内部并发 8（ocr-scan-one.sh 默认）
#   - 已有非空 scan.json 的任务自动跳过（断点续跑）
#   - 失败重试最多 3 次（OCR_LLM_MAX_RETRIES 已在 config/环境层，这里只重试进程级失败）
#   - 汇总写 summary.csv：task_id,status,duration_sec,files_reviewed,comments,total_tokens
#   - 重跑时自动把 summary.csv 里 failed_after_* 行剔除，让失败任务重新入列
set -u
IDS_FILE="${1:?用法: ocr-scan-batch.sh <ids_file> [exclude_id]}"
EXCLUDE="${2:-}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TASK_ROOT="${TASK_ROOT:?请设置 TASK_ROOT（工作根目录）}"
SUMMARY="$TASK_ROOT/summary.csv"
DRIVER_LOG="$TASK_ROOT/driver.log"
MAX_RETRY="${MAX_RETRY:-10}"
export OCR_LLM_TOKEN="${OCR_LLM_TOKEN:?OCR_LLM_TOKEN 未设置}"

mkdir -p "$TASK_ROOT"
touch "$SUMMARY"
grep -qv '^$' "$SUMMARY" || echo "task_id,status,duration_sec,files_reviewed,comments,total_tokens" > "$SUMMARY"
# 剔除旧的 failed 行，让失败任务可以重跑（成功/解析行保留作历史）
grep -v ',failed_after_' "$SUMMARY" > "$SUMMARY.tmp" && mv "$SUMMARY.tmp" "$SUMMARY"

log() { echo "$(date '+%F %T') $*" | tee -a "$DRIVER_LOG"; }

log "=== batch start: $IDS_FILE (exclude=$EXCLUDE) ==="
while IFS=, read -r TASK_ID || [ -n "$TASK_ID" ]; do
  TASK_ID="$(echo "$TASK_ID" | tr -d ' \r')"
  [ -z "$TASK_ID" ] && continue
  [ "$TASK_ID" = "$EXCLUDE" ] && { log "skip excluded: $TASK_ID"; continue; }

  OUT="$TASK_ROOT/out/$TASK_ID"
  # 断点续跑：已有成功结果就跳过
  if [ -s "$OUT/scan.json" ] && grep -q '"status": *"success"' "$OUT/scan.json" 2>/dev/null; then
    log "skip done: $TASK_ID (scan.json exists)"
    continue
  fi

  attempt=1
  while [ $attempt -le $MAX_RETRY ]; do
    log "task $TASK_ID attempt $attempt/$MAX_RETRY start"
    t0=$(date +%s)
    mkdir -p "$OUT"
    if bash "$SCRIPT_DIR/ocr-scan-one.sh" "$TASK_ID" >> "$OUT/driver.out" 2>&1; then
      dur=$(( $(date +%s) - t0 ))
      # 解析 scan.json 汇总
      read -r status files comments tokens <<< "$(python - "$OUT/scan.json" <<'EOF'
import json,sys
try:
    d=json.load(open(sys.argv[1],encoding="utf-8"))
    s=d.get("summary",{})
    print(d.get("status","?"), s.get("files_reviewed","?"), s.get("comments","?"), s.get("total_tokens","?"))
except Exception:
    print("parse_error","?","?","?")
EOF
)"
      echo "$TASK_ID,$status,$dur,$files,$comments,$tokens" >> "$SUMMARY"
      log "task $TASK_ID done: status=$status ${dur}s files=$files comments=$comments tokens=$tokens"
      break
    else
      rc=$?
      log "task $TASK_ID attempt $attempt FAILED rc=$rc"
      attempt=$((attempt+1))
      [ $attempt -le $MAX_RETRY ] && sleep 15
    fi
  done
  if [ $attempt -gt $MAX_RETRY ]; then
    echo "$TASK_ID,failed_after_${MAX_RETRY},,,," >> "$SUMMARY"
    log "task $TASK_ID GAVE UP after $MAX_RETRY attempts"
  fi
done < <(grep -v '^$' "$IDS_FILE")
log "=== batch end ==="