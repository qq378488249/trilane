#!/bin/bash
# 3 路并行 OCR 扫描驱动：任务池 + 工作进程，互不阻塞
# 用法: ./ocr-scan-batch3.sh <ids_file> [exclude_id]
# 设计:
#   - PARALLEL 路工作进程（默认 3），每个进程内 ocr 并发 OCR_CONC（默认 3）
#   - 单任务卡死不阻塞其他：工作进程带独立墙钟超时（TASK_WALLCLOCK_MIN，默认 240 分钟），
#     超时直接杀进程、记 timeout、领下一个任务
#   - 任务级重试 MAX_RETRY（默认 3）；会话级续跑由 ocr-scan-one.sh 负责
#   - 断点续跑：scan.json 已 success 的任务跳过
#   - 汇总写 summary.csv（3 路共用，追加写天然安全：单行 < PIPE_BUF）
set -u
IDS_FILE="${1:?用法: ocr-scan-batch3.sh <ids_file> [exclude_id]}"
EXCLUDE="${2:-}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TASK_ROOT="${TASK_ROOT:?请设置 TASK_ROOT（工作根目录）}"
SUMMARY="$TASK_ROOT/summary.csv"
DRIVER_LOG="$TASK_ROOT/driver3.log"
QUEUE_FILE="$TASK_ROOT/queue.txt"
LOCK_DIR="$TASK_ROOT/.queue.lock"
PARALLEL="${PARALLEL:-3}"
OCR_CONC="${OCR_CONCURRENCY:-3}"
MAX_RETRY="${MAX_RETRY:-3}"
TASK_WALLCLOCK_MIN="${TASK_WALLCLOCK_MIN:-240}"
export OCR_LLM_TOKEN="${OCR_LLM_TOKEN:?OCR_LLM_TOKEN 未设置}"
export OCR_CONCURRENCY="$OCR_CONC"

mkdir -p "$TASK_ROOT"
touch "$SUMMARY"
grep -qv '^$' "$SUMMARY" || echo "task_id,status,duration_sec,files_reviewed,comments,total_tokens" > "$SUMMARY"
grep -v ',failed_after_' "$SUMMARY" > "$SUMMARY.tmp" && mv "$SUMMARY.tmp" "$SUMMARY"

log() { echo "$(date '+%F %T') [$WORKER_TAG] $*" >> "$DRIVER_LOG"; }

# 从队列取下一个未完成任务并原子性认领（mkdir 锁保证多路不重复领取；MSYS 没有 flock）
# 认领标记：在任务输出目录下创建 .claim 子目录，处理完删除
next_task() {
  local tries=0
  until mkdir "$LOCK_DIR" 2>/dev/null; do
    tries=$((tries+1))
    [ $tries -gt 300 ] && { echo ""; return 1; }
    sleep 1
  done
  local result=""
  while read -r TID; do
    [ -z "$TID" ] && continue
    # 已完成的任务跳过
    # 已完成的任务跳过（status 可能是 success 或 completed_with_errors，后者是部分子任务失败但整体成功）
    if [ -s "$TASK_ROOT/out/$TID/scan.json" ] && grep -qE '"status": *"(success|completed_with_errors)"' "$TASK_ROOT/out/$TID/scan.json" 2>/dev/null; then
      continue
    fi
    # 已被别的 worker 认领的任务不重复领取
    if [ -d "$TASK_ROOT/out/$TID.claim" ]; then
      continue
    fi
    # 原子性认领：在锁保护下创建 .claim 目录
    if mkdir "$TASK_ROOT/out/$TID.claim" 2>/dev/null; then
      result="$TID"
      break
    fi
  done < "$QUEUE_FILE"
  rmdir "$LOCK_DIR"
  if [ -n "$result" ]; then echo "$result"; return 0; fi
  return 1
}

# 构建队列（排除 exclude_id 与已完成）
grep -v '^$' "$IDS_FILE" | grep -vx "$EXCLUDE" > "$QUEUE_FILE" 2>/dev/null || true
[ -n "$EXCLUDE" ] && sed -i "/^${EXCLUDE}$/d" "$QUEUE_FILE" 2>/dev/null || true

# release_claim 保留，供 run_worker 处理完后删除认领标记
release_claim() {
  rmdir "$TASK_ROOT/out/$1.claim" 2>/dev/null || true
}

run_worker() {
  WORKER_TAG="w$1"
  while true; do
    TID="$(next_task)" || { log "queue empty, worker exit"; return 0; }
    OUT="$TASK_ROOT/out/$TID"
    mkdir -p "$OUT"
    attempt=1
    while [ $attempt -le $MAX_RETRY ]; do
      log "task $TID attempt $attempt/$MAX_RETRY start"
      t0=$(date +%s)
      # 墙钟超时：timeout 杀掉整棵进程树？MSYS 下 timeout 只杀直接子进程，
      # ocr 是 node，可能残留。先试 timeout，结束后补杀该任务的 node。
      timeout --kill-after=30 "$(( TASK_WALLCLOCK_MIN * 60 ))" \
        bash "$SCRIPT_DIR/ocr-scan-one.sh" "$TID" >> "$OUT/driver.out" 2>&1
      rc=$?
      # 补杀残留：同一 repo 的 node 进程
      # TASK_ROOT 由环境变量指定；转义成 powershell 正则字面量以兼容任意路径
      _PS_ROOT="$(printf '%s' "$TASK_ROOT" | sed 's|[][\\^$.*+?(){}|]|\\&|g')"
      powershell -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { \$_.CommandLine -match '${_PS_ROOT}/src/$TID' -and \$_.Name -eq 'node.exe' } | ForEach-Object { Stop-Process -Id \$_.ProcessId -Force }" >/dev/null 2>&1
      dur=$(( $(date +%s) - t0 ))
      if [ $rc -eq 124 ] || [ $rc -eq 137 ]; then
        log "task $TID attempt $attempt TIMEOUT after ${dur}s"
        echo "$TID,timeout,$dur,,," >> "$SUMMARY"
        attempt=$((attempt+1))
        continue
      fi
      if [ $rc -eq 0 ]; then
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
        echo "$TID,$status,$dur,$files,$comments,$tokens" >> "$SUMMARY"
        log "task $TID done: status=$status ${dur}s files=$files comments=$comments tokens=$tokens"
        break
      fi
      log "task $TID attempt $attempt FAILED rc=$rc"
      attempt=$((attempt+1))
      [ $attempt -le $MAX_RETRY ] && sleep 15
    done
    if [ $attempt -gt $MAX_RETRY ]; then
      echo "$TID,failed_after_${MAX_RETRY},,,," >> "$SUMMARY"
      log "task $TID GAVE UP after $MAX_RETRY attempts"
    fi
    release_claim "$TID"
  done
}

# 构建队列（排除 exclude_id 与已完成）
grep -v '^$' "$IDS_FILE" | grep -vx "$EXCLUDE" > "$QUEUE_FILE" 2>/dev/null || true
[ -n "$EXCLUDE" ] && sed -i "/^${EXCLUDE}$/d" "$QUEUE_FILE" 2>/dev/null || true

echo "$(date '+%F %T') === batch3 start: $IDS_FILE (exclude=$EXCLUDE parallel=$PARALLEL conc=$OCR_CONC wallclock=${TASK_WALLCLOCK_MIN}min) ===" >> "$DRIVER_LOG"
for i in $(seq 1 "$PARALLEL"); do
  run_worker "$i" &
done
wait
echo "$(date '+%F %T') === batch3 end ===" >> "$DRIVER_LOG"