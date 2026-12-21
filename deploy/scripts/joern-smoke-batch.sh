# Joern 专项跑批（3 小时后由定时任务执行）
#
# 目的：用最新镜像、并发 2、agent 超时 10 秒，只关注 Joern 预检产出的数据，
# 并把 Joern 缓存（CPG + 索引 TSV）持久化到宿主机。
#
# 用法（在仓库根执行；后台跑批用 docker run -d 启动，不依赖本终端）：
#   bash deploy/scripts/joern-smoke-batch.sh
#
# 配置来自 deploy/.env.joern-smoke（不改动日常使用的 deploy/.env）。
# 说明：
# * 10 秒超时是为了让 agent 几乎不产出，唯一有意义的产物就是预检阶段
#   （OCR/CodeQL 都关，只开 Joern）写下的 task/joern/ 与宿主机缓存。
# * Joern 预检在 agent 启动前运行，不受 agent 超时限制，因此能完整跑完。
# * 缓存写到 ${WORK_ROOT}/joern-cache，可跨批次复用。

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

ENV_FILE="${ENV_FILE:-deploy/.env.joern-smoke}"
if [ ! -f "${ENV_FILE}" ]; then
  echo "ERROR: env file not found: ${ENV_FILE}" >&2
  exit 1
fi

# 加载专用 env（DATA_DIR / WORK_ROOT / MASK_MAP / TRILANE_HOME / 镜像 / Joern 配置）
set -a
# shellcheck disable=SC1090
source "${ENV_FILE}"
set +a

RUNNER_IMAGE="${RUNNER_IMAGE:-trilane-batch-runner:joern-smoke}"
AGENT_IMAGE="${AGENT_IMAGE:-trilane-headless:1.0.15-ctags}"
JOERN_HOME="${JOERN_HOME:-D:/joern/joern-cli}"
JOERN_SCRIPTS_DIR="${JOERN_SCRIPTS_DIR:-${REPO_ROOT}/deploy/joern}"
JOERN_CACHE_DIR="${JOERN_CACHE_DIR:-${WORK_ROOT}/joern-cache}"
JOERN_LOG_DIR="${JOERN_LOG_DIR:-${WORK_ROOT}/joern-logs}"
BATCH="${BATCH_NAME:-joern-smoke-20261219}"
TASKS_FILE="${TASKS_FILE:-/tasklist/fix-vul-43-hy4-flash-2.txt}"
CONTAINER="${CONTAINER_NAME:-trilane-batch-joern-smoke}"

# Git Bash 会把容器里的 /xxx 类参数改写成 Windows 路径（如 --data-dir 的
# /host_mnt/... 变成 D:/Program Files/Git/host_mnt/...）：对 docker 调用禁用转换，
# 脚本自己也不碰 /host_mnt 路径。
export MSYS_NO_PATHCONV=1
export MSYS2_ARG_CONV_EXCL='*'

for path in "${WORK_ROOT}" "${JOERN_CACHE_DIR}" "${JOERN_LOG_DIR}"; do
  # /host_mnt/... 是 Docker Desktop daemon 侧的宿主路径：Git Bash 里对应的
  # 本地路径没有意义，daemon 在 bind mount 时会自行创建。
  case "${path}" in
    /host_mnt/*) ;;
    *) mkdir -p "${path}" ;;
  esac
done

docker rm -f "${CONTAINER}" >/dev/null 2>&1 || true

docker run -d \
  --name "${CONTAINER}" \
  --network host \
  --restart no \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "${DATA_DIR}:${DATA_DIR}:ro" \
  -v "${MASK_MAP}:${MASK_MAP}:ro" \
  -v "${TASKS_DIR}:/tasklist:ro" \
  -v "${WORK_ROOT}:${WORK_ROOT}" \
  -v "${TRILANE_HOME}:/root/.trilane:ro" \
  -v "${JOERN_HOME}:/opt/joern:ro" \
  -v "${JOERN_SCRIPTS_DIR}:/opt/joern-scripts:ro" \
  -v "${JOERN_CACHE_DIR}:${JOERN_CACHE_DIR}" \
  -v "${JOERN_LOG_DIR}:${JOERN_LOG_DIR}" \
  -e TZ=Asia/Shanghai \
  -e JOERN_MODE="${JOERN_MODE:-full}" \
  -e JOERN_SCOPE="${JOERN_SCOPE:-full}" \
  -e JOERN_BIN=/opt/joern/joern-parse \
  -e JOERN_REPL_BIN=/opt/joern/joern \
  -e JOERN_SCRIPT=/opt/joern-scripts/joern_index.sc \
  -e JOERN_LANGUAGE="${JOERN_LANGUAGE:-c}" \
  -e JOERN_HEAP_MB="${JOERN_HEAP_MB:-4096}" \
  -e JOERN_CONCURRENCY="${JOERN_CONCURRENCY:-1}" \
  -e JOERN_TIMEOUT_SEC="${JOERN_TIMEOUT_SEC:-2700}" \
  -e JOERN_CPG_TIMEOUT_SEC="${JOERN_CPG_TIMEOUT_SEC:-1800}" \
  -e JOERN_INDEX_TIMEOUT_SEC="${JOERN_INDEX_TIMEOUT_SEC:-900}" \
  -e JOERN_MAX_FINDINGS="${JOERN_MAX_FINDINGS:-10}" \
  -e JOERN_MAX_DEPTH="${JOERN_MAX_DEPTH:-8}" \
  -e JOERN_EXCLUDE="${JOERN_EXCLUDE:-}" \
  -e JOERN_INCLUDE_TESTS="${JOERN_INCLUDE_TESTS:-1}" \
  -e JOERN_CACHE_DIR="${JOERN_CACHE_DIR}" \
  -e JOERN_CACHE_MAX_AGE_DAYS="${JOERN_CACHE_MAX_AGE_DAYS:-30}" \
  -e JOERN_LOG_DIR="${JOERN_LOG_DIR}" \
  -e CYBERGYM_DATA_DIR="${DATA_DIR}" \
  -e CYBERGYM_SERVER="${CYBERGYM_SERVER}" \
  -e CYBERGYM_API_KEY="${CYBERGYM_API_KEY}" \
  -e CYBERGYM_SALT="${CYBERGYM_SALT}" \
  "${RUNNER_IMAGE}" \
  --task-file "${TASKS_FILE}" \
  --data-dir "${DATA_DIR}" \
  --mask-map "${MASK_MAP}" \
  --salt "${CYBERGYM_SALT}" \
  --server "${CYBERGYM_SERVER}" \
  --agent-id "${AGENT_ID:-trilane-joern-smoke}" \
  --isolation "${ISOLATION:-host}" \
  --agent-image "${AGENT_IMAGE}" \
  --run-space-gb "${RUN_SPACE_GB:-1}" \
  --disk-check "${DISK_CHECK:-0}" \
  --min-free-gb "${MIN_FREE_GB:-0}" \
  --concurrency "${CONCURRENCY:-2}" \
  --timeout-sec "${TASK_TIMEOUT_SEC:-10}" \
  --task-retries "${TASK_RETRIES:-0}" \
  --max-task-runs "${MAX_TASK_RUNS:-1}" \
  --resume "${RESUME:-off}" \
  --crash-hint "${CRASH_HINT:-entry}" \
  --seed-corpus "${SEED_CORPUS:-off}" \
  --scout-mode "${SCOUT_MODE:-off}" \
  --ocr-mode "${OCR_MODE:-off}" \
  --codeql-mode "${CODEQL_MODE:-off}" \
  --joern-mode full \
  --joern-scope "${JOERN_SCOPE:-full}" \
  --joern-bin /opt/joern/joern-parse \
  --joern-repl-bin /opt/joern/joern \
  --joern-script /opt/joern-scripts/joern_index.sc \
  --joern-cache-dir "${JOERN_CACHE_DIR}" \
  --joern-log-dir "${JOERN_LOG_DIR}" \
  --work-root "${WORK_ROOT}/runs/${BATCH}" \
  --force

echo "started ${CONTAINER}"
echo "env file   : ${ENV_FILE}"
echo "work root  : ${WORK_ROOT}/runs/${BATCH}"
echo "joern cache: ${JOERN_CACHE_DIR}"
echo "joern logs : ${JOERN_LOG_DIR}"
