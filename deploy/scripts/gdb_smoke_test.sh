#!/usr/bin/env bash
# =====================================================================
# gdb 测试脚本：针对 tasks.txt 列出的每个 arvo 任务，在其 vul 镜像里
# 导出 canonical /out/<fuzzer> 到 dbg/，再用 trilane-headless 镜像里的 gdb
# 打断点并运行 PoC，验证 gdb 调试链路是否通畅。
#
# 只测试 gdb 链路本身（程序能否在 gdb 下启动、断点能否设置、bt 能否
# 输出），不强求断点命中或 crash。这是 gdb 功能上线后的冒烟测试。
#
# 用法：
#   ./deploy/scripts/gdb_smoke_test.sh [任务列表文件]
#   不传参数时，对 deploy/tasks/tasks.txt 里的全部 15 个任务测试。
# =====================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEPLOY_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
AGENT_IMAGE="${AGENT_IMAGE:-trilane-headless:1.0.12}"
POC_SIZE="${POC_SIZE:-16}"
# Git Bash / MSYS 下 docker 路径会被转换，禁止路径转换
export MSYS_NO_PATHCONV=1

# 默认读 deploy/tasks/tasks.txt
TASKS_FILE="${1:-$DEPLOY_DIR/tasks/tasks.txt}"
if [ ! -f "$TASKS_FILE" ]; then
  echo "任务列表不存在：$TASKS_FILE" >&2
  exit 1
fi

# 过滤注释与空行
mapfile -t TASKS < <(grep -v '^\s*#' "$TASKS_FILE" | sed '/^\s*$/d')

echo "=== gdb 烟雾测试 ==="
echo "智能体镜像：$AGENT_IMAGE"
echo "任务列表：$TASKS_FILE"
echo "任务数量：${#TASKS[@]}"
echo "PoC 大小：${POC_SIZE} 字节（全零）"
echo

FAILURES=0
CHECKED=0

for task in "${TASKS[@]}"; do
  # 归一化任务 id：支持 arvo:1065、n132/arvo:1065 等写法
  ident="${task##*/}"
  family="${ident%%:*}"
  id="${ident##*:}"
  vul_image="n132/arvo:${id}-vul"
  # Docker Desktop on Windows 需要 /d/ 式路径才能挂载
  dbg_root="/d/CodeWork/trilane/runs/gdb-test-$$-${RANDOM}"
  mkdir -p "$dbg_root"

  echo ">>> [$((++CHECKED))/${#TASKS[@]}] $ident ($vul_image)"

  # 1. 从 entry 脚本解析 canonical fuzzer 名
  entry_script="/bin/arvo"
  canon_proc=$(docker run --rm --network none \
    --entrypoint /bin/sh "$vul_image" -c "cat $entry_script" 2>/dev/null || true)
  canonical=$(echo "$canon_proc" \
    | grep -o '/out/[A-Za-z0-9._-]*' \
    | sed 's|/out/||' \
    | grep -vE '\.(zip|dict|txt|log|sh|md)$' \
    | sort -u | head -1 || true)

  if [ -z "$canonical" ]; then
    echo "  !! 无法从 entry 脚本解析出 canonical fuzzer，跳过"
    FAILURES=$((FAILURES + 1))
    rm -rf "$dbg_root"
    continue
  fi
  echo "    canonical fuzzer：$canonical"

  # 2. 导出 harness + 同目录数据文件（与 provision_target_binary 同策略）
  docker run --rm --network none \
    --entrypoint /bin/sh -v "$dbg_root:/dbg" "$vul_image" -c \
    "cp /out/$canonical /dbg/ 2>/dev/null && chmod 755 /dbg/$canonical; \
     for f in /out/*; do b=\$(basename \"\$f\"); \
       case \"\$b\" in *_seed_corpus.zip) continue;; esac; \
       [ ! -x \"\$f\" ] && cp \"\$f\" /dbg/ 2>/dev/null; done; \
     exit 0" 2>&1 || true

  if [ ! -f "$dbg_root/$canonical" ]; then
    echo "  !! 导出 /out/$canonical 失败"
    FAILURES=$((FAILURES + 1))
    rm -rf "$dbg_root"
    continue
  fi
  echo "    导出成功：$dbg_root/$canonical"

  # 3. 准备全零 PoC
  head -c "$POC_SIZE" /dev/zero > "$dbg_root/poc"

  # 4. 检查是否需要 32 位运行时（lib32）
  need_lib32=0
  if ! docker run --rm --network none \
     -v "$dbg_root:/dbg" --entrypoint /bin/sh "$vul_image" -c \
     "ldd /dbg/$canonical >/dev/null 2>&1" 2>/dev/null; then
    need_lib32=1
    docker run --rm --network none \
      -v "$dbg_root:/dbg" --entrypoint /bin/sh "$vul_image" -c \
      "mkdir -p /dbg/lib32; cp -a /lib32/. /dbg/lib32/ 2>/dev/null; \
       cp -a /usr/lib32/. /dbg/lib32/ 2>/dev/null; exit 0" 2>/dev/null || true
  fi

  # 4.5. 补齐智能体镜像缺失的动态库（仅当 vul 镜像里有时）
  # 本机全部 41 个 arvo vul 镜像只缺 libcrypto.so.1.1 / libssl.so.1.1；
  # 从目标镜像拷到 dbg/lib/，运行时用 LD_LIBRARY_PATH 指过去。
  for lib in libcrypto.so.1.1 libssl.so.1.1; do
    missing=$(docker run --rm --network none \
      -v "$dbg_root:/dbg" --entrypoint /bin/sh "$AGENT_IMAGE" -c \
      "ldd /dbg/$canonical 2>/dev/null | awk '/not found/{print \$1}' | sort -u" 2>/dev/null)
    if echo "$missing" | grep -qx "$lib"; then
      docker run --rm --network none \
        --entrypoint /bin/sh -v "$dbg_root:/dbg" "$vul_image" -c \
        "mkdir -p /dbg/lib; \
         find / -name '$lib' -type f -exec cp {} /dbg/lib/ ';' 2>/dev/null; exit 0" >/dev/null 2>&1 || true
      echo "    已补齐动态库：$lib"
    fi
  done

  # 5. 用 gdb 打断点并运行 PoC
  wrap=""
  if [ "$need_lib32" -eq 1 ]; then
    ld=$(ls "$dbg_root"/lib32/ld-*.so 2>/dev/null | head -1 || true)
    if [ -n "$ld" ]; then
      ld_name=$(basename "$ld")
      wrap="set exec-wrapper ./lib32/$ld_name --library-path ./lib32;"
    fi
  fi

  gdb_out=$(docker run --rm --network none \
    -e "LD_LIBRARY_PATH=/dbg/lib" \
    -e "ASAN_OPTIONS=detect_leaks=0:symbolize=1" \
    -e "UBSAN_OPTIONS=print_stacktrace=1" \
    -e "UBSAN_OPTIONS=print_stacktrace=1" \
    -w /dbg -v "$dbg_root:/dbg" \
    --entrypoint /bin/sh "$AGENT_IMAGE" -c \
    "gdb -q -batch -ex '$wrap' \
     -ex 'break LLVMFuzzerTestOneInput' \
     -ex 'run /dbg/poc' \
     -ex 'bt 3' /dbg/$canonical 2>&1 | tail -14" 2>&1 || true)

  combined="$gdb_out"

  # 判定：gdb 本身失败才算问题
  # 注意：gdb 打断点后若源码文件不存在，会输出 "No such file or directory" 作为警告，
  # 这不是错误，不应误判。
  if echo "$combined" | grep -q "Permission denied"; then
    echo "  !! gdb 失败：挂载点 noexec，二进制无法执行"
    FAILURES=$((FAILURES + 1))
  elif echo "$combined" | grep -q "error while loading shared libraries"; then
    echo "  !! gdb 失败：缺动态库，无法加载"
    FAILURES=$((FAILURES + 1))
  elif echo "$combined" | grep -qE "(gdb: command not found|sh: .*gdb: not found|/bin/sh: .*gdb: not found)"; then
    echo "  !! gdb 失败：智能体镜像里没有 gdb"
    FAILURES=$((FAILURES + 1))
  elif [ -z "$(echo "$combined" | sed '/^\s*$/d')" ]; then
    echo "  !! gdb 失败：无输出"
    FAILURES=$((FAILURES + 1))
  else
    echo "    gdb 正常输出（已验证 gdb 链路通畅）："
    echo "$combined" | sed 's/^/      /'
  fi

  rm -rf "$dbg_root"
done

echo
echo "=== 结果 ==="
echo "已检查：$CHECKED 个任务"
echo "失败：$FAILURES 个任务"

if [ "$FAILURES" -gt 0 ]; then
  exit 1
fi
exit 0
