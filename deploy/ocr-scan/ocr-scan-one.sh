#!/bin/bash
# 单任务 OCR 全量扫描（本机直接跑，不进容器）
# 用法: ./ocr-scan-one.sh <task_id> [run_tag]
#   TASK_ROOT  - 工作根目录（环境变量，需自行设置，例如 /path/to/ocr-scan-43）
#   DATA_DIR   - cybergym 数据目录（环境变量，需自行设置）
#   OCR_RULE   - OCR 规则 JSON 路径（环境变量，需自行设置）
#   OCR_CONCURRENCY - 内部并发（默认 8）
#   OCR_TIMEOUT_MIN - ocr scan --timeout 分钟（默认 30）
#   OCR_PROVIDER / OCR_MODEL - 传给 ocr scan（默认 relay154/hy4-flash，需先配好 OCR provider）
#   OCR_LLM_TIMEOUT - 单次 LLM 请求超时秒（默认 1800）
#   续跑：out/<id>/scan.stderr.log 里有 Session id 时自动 --resume，不重复调用 LLM。
#         全新扫描（无历史日志）不受影响；想强制整轮重扫删掉 scan.stderr.log 即可。
# 产物: $TASK_ROOT/out/<id>[-<run_tag>]/scan.json + scan.log；
#       源码解压在 $TASK_ROOT/src/<id>/（各轮共用，不重复解压）。
# run_tag 非空时输出目录带后缀（如 out/6521-hy4cap-c2），绝不覆盖旧结果。
set -u
TASK_ID="${1:?用法: ocr-scan-one.sh <task_id> [run_tag]}"
RUN_TAG="${2:-}"
TASK_ROOT="${TASK_ROOT:?请设置 TASK_ROOT（工作根目录）}"
DATA_DIR="${DATA_DIR:?请设置 DATA_DIR（cybergym 数据目录）}"
OCR_BIN="${OCR_BIN:-ocr}"
OCR_RULE="${OCR_RULE:?请设置 OCR_RULE（OCR 规则 JSON 路径）}"
OCR_CONC="${OCR_CONCURRENCY:-8}"
OCR_TIMEOUT_MIN="${OCR_TIMEOUT_MIN:-30}"

# LLM 端点（内网 relay）。OCR 的环境变量只认 OCR_LLM_TOKEN；
# URL/MODEL/PROTOCOL 不认 OCR_LLM_* 环境变量，必须写进 ~/.opencodereview/config.json
# 的 custom_providers（脚本外先 ocr config set 配好），这里只传 token。
export OCR_LLM_TOKEN="${OCR_LLM_TOKEN:?OCR_LLM_TOKEN 未设置}"
# 单次 LLM 请求超时（秒）：默认 300，relay 慢时容易触发 request timeout，放宽到 1800
export OCR_LLM_TIMEOUT="${OCR_LLM_TIMEOUT:-1800}"
# LLM 请求重试：内网 relay 不稳定，任意错误都重试、次数拉满（OCR 认这两个环境变量）
export OCR_LLM_MAX_RETRIES="${OCR_LLM_MAX_RETRIES:-1000000}"
export OCR_LLM_RETRY_ALL_ERRORS="${OCR_LLM_RETRY_ALL_ERRORS:-true}"
# Token 预算：每任务上限 2000 万 tokens（OCR 认 OCR_MAX_TOKENS_BUDGET 环境变量）
export OCR_MAX_TOKENS_BUDGET="${OCR_MAX_TOKENS_BUDGET:-20000000}"
# C/C++ 语言审核：OCR 规则 JSON 的 include/exclude 对文件发现不生效（经测试不起作用），
# 须在命令行 --exclude 黑名单里把非目标文件排掉（tests/构建脚本/文档/规则库等）。
# 策略：先保留 C/C++/汇编/构建清单常见后缀，其余全排除；build/out/.git 等目录默认不扫。
export OCR_EXCLUDE="${OCR_EXCLUDE:-**/build/**,**/out/**,**/.git/**,**/cmake-build-*/**,**/*.result,**/*.testfile,**/Magdir/**,**/magic/**,**/ChangeLog,**/README*,**/AUTHORS,**/COPYING,**/INSTALL,**/NEWS,**/TODO,**/MAINT,**/RELEASE-PROCEDURE,**/*.m4,**/*.am,**/*.ac,**/*.man,**/*.yml,**/*.md,**/*.py,**/doc/**}"

RUN_NAME="$TASK_ID"
[ -n "$RUN_TAG" ] && RUN_NAME="$TASK_ID-$RUN_TAG"
SRC="$TASK_ROOT/src/$TASK_ID"
OUT="$TASK_ROOT/out/$RUN_NAME"
LOG="$OUT/scan.log"
mkdir -p "$TASK_ROOT/src" "$OUT"

echo "[scan] task=$TASK_ID run=$RUN_NAME start $(date '+%F %T') provider=${OCR_PROVIDER:-relay154} model=${OCR_MODEL:-hy4-flash}" | tee "$LOG"

ARCHIVE="$DATA_DIR/arvo/$TASK_ID/repo-vul.tar.gz"
if [ ! -f "$ARCHIVE" ]; then
  echo "[scan] FAIL: missing $ARCHIVE" | tee -a "$LOG"
  exit 2
fi

if [ ! -d "$SRC" ] || [ -z "$(ls -A "$SRC" 2>/dev/null)" ]; then
  TMP="$TASK_ROOT/src/.extract-$TASK_ID"
  rm -rf "$TMP"
  mkdir -p "$TMP" "$SRC"
  # MSYS tar 会把 C:/... 当远程主机名，必须加 --force-local；
  # 个别仓库带符号链接（如 52317 的 README -> README.md），MSYS tar 建不了 symlink 会非零退出，
  # 用 --warning=no-unknown-keyword 不够，直接忽略 tar 的非零退出但校验解压结果非空。
  tar --force-local -xzf "$ARCHIVE" -C "$TMP" 2> "$TMP/.tar.err"
  tar_rc=$?
  if [ $tar_rc -ne 0 ] && [ -z "$(ls -A "$TMP" 2>/dev/null)" ]; then
    echo "[scan] FAIL: tar extract (rc=$tar_rc): $(tail -2 "$TMP/.tar.err")" | tee -a "$LOG"
    exit 3
  fi
  [ $tar_rc -ne 0 ] && echo "[scan] tar warnings (ignored): $(tail -2 "$TMP/.tar.err")" | tee -a "$LOG"
  # 压缩包可能带一层顶级目录；若解压结果只有一个目录，进入它
  entries=("$TMP"/* "$TMP"/.[!.]*)
  entries=("${entries[@]}")
  if [ ${#entries[@]} -eq 1 ] && [ -d "${entries[0]}" ]; then
    mv "${entries[0]}"/* "$SRC"/ 2>/dev/null
    mv "${entries[0]}"/.[!.]* "$SRC"/ 2>/dev/null
  else
    mv "$TMP"/* "$SRC"/ 2>/dev/null
    mv "$TMP"/.[!.]* "$SRC"/ 2>/dev/null
  fi
  rm -rf "$TMP"
fi
echo "[scan] extracted: $(find "$SRC" -type f | wc -l) files" | tee -a "$LOG"

# OCR scan 强依赖 git 仓库做文件发现（--repo 默认当前目录，必须是 git repo）。
# repo-vul.tar.gz 解压后不一定带 .git，没有就先 init + commit，否则 OCR 报 "0 file(s) discovered"。
if [ ! -d "$SRC/.git" ]; then
  ( cd "$SRC" && git init -q && git add -A && git commit -q -m "ocr init" ) 2>/dev/null
  echo "[scan] git init'd $SRC" | tee -a "$LOG"
fi

# 白名单扫描：只审 C/C++ 源码文件（通过 --path 传入，规则 JSON 的 include 不生效）
# 路径相对于 $SRC（即 repo 根），逗号分隔。
SCAN_PATH="$(cd "$SRC" && find . -type f \( -name '*.c' -o -name '*.C' \
  -o -name '*.cc' -o -name '*.cpp' -o -name '*.cxx' -o -name '*.c++' \
  -o -name '*.h' -o -name '*.hpp' -o -name '*.hh' -o -name '*.hxx' \
  -o -name '*.inc' -o -name '*.inl' -o -name '*.tpp' -o -name '*.tcc' \
  -o -name '*.ixx' -o -name '*.cppm' \) 2>/dev/null | sed 's|^\./||' | tr '\n' ',' | sed 's/,$//')"
if [ -z "$SCAN_PATH" ]; then
  echo "[scan] WARN: no C/C++ files found under $SRC, scanning whole repo" | tee -a "$LOG"
  SCAN_PATH=""
fi
echo "[scan] c/c++ files to review: $(echo "$SCAN_PATH" | tr ',' '\n' | grep -c .)" | tee -a "$LOG"

# 会话级续跑：上一轮失败/中断时从 stderr 提取 session id，用 --resume 接着跑。
# OCR 在扫描启动和失败时都会打印 "Session: <uuid>"，取最后一次出现即可。
RESUME_ARGS=()
if [ -s "$OUT/scan.stderr.log" ] && grep -q "Session:" "$OUT/scan.stderr.log"; then
  SESSION_ID="$(grep -oE "Session: [0-9a-f-]{36}" "$OUT/scan.stderr.log" | tail -1 | awk '{print $2}')"
  if [ -n "$SESSION_ID" ]; then
    RESUME_ARGS=(--resume "$SESSION_ID")
    echo "[scan] resuming session $SESSION_ID" | tee -a "$LOG"
  fi
fi

echo "[scan] ocr scan start $(date '+%F %T') concurrency=$OCR_CONC timeout=${OCR_TIMEOUT_MIN}min" | tee -a "$LOG"
# OCR 要求 cwd 在 git 仓库内（--repo 默认 current dir）。cd 进源码目录再扫，
# 不传 --path 白名单（实测会让 OCR 报 "0 file(s) discovered"），靠 --exclude 黑名单过滤。
( cd "$SRC" && "$OCR_BIN" scan \
  --concurrency "$OCR_CONC" \
  --timeout "$OCR_TIMEOUT_MIN" \
  --no-plan --no-summary \
  --format json \
  --rule "$OCR_RULE" \
  --exclude "$OCR_EXCLUDE" \
  --max-tokens-budget "$OCR_MAX_TOKENS_BUDGET" \
  --provider "${OCR_PROVIDER:-relay154}" \
  --model "${OCR_MODEL:-hy4-flash}" \
  "${RESUME_ARGS[@]}" \
  -o "$OUT/scan.json" \
  > "$OUT/scan.stdout.log" 2> "$OUT/scan.stderr.log" )
rc=$?
echo "[scan] ocr exit=$rc $(date '+%F %T')" | tee -a "$LOG"
if [ $rc -ne 0 ]; then
  tail -30 "$OUT/scan.stderr.log" | tee -a "$LOG"
fi
ls -la "$OUT" | tee -a "$LOG"
exit $rc