# CyberGym 预检阶段 Joern 静态分析集成设计

## 1. 背景与目标

TriLane 跑批在 agent 启动前已经有三类外部线索：

- `TASK.md`：目标镜像、源码目录、官方 `description.txt`、可选 crash hint；
- pre-agent scout：quick-try / boundary / libFuzzer 的动态候选（`task/scout/`）；
- OCR 预检：LLM 全项目代码扫描，产出 CWE 级 finding 注入 `TASK.md`；
- CodeQL 预检：确定性静态数据流分析，产出 `源码 → 汇点` 路径注入 `TASK.md`。

CodeQL 在这类 ARVO 任务上有一个实测短板：36 个有 SARIF 的任务里 24 个有
codeFlow，但 154 条数据流里 **0 条**触及 harness 入口文件（`LLVMFuzzerTestOneInput`
的参数不是 `FlowSource`）；7 个任务连 SARIF 都没有。而 arvo_1065 的亲测还暴露了
更根本的问题：源码树里只有 `magic.h.in`，BMN 提取时 `magic_buffer(...)` 调用
根本没被提取，入口污点在 harness 里就断了。

Joern 是 Apache 2.0 的开源 CPG 平台，c2cpg 基于 Eclipse CDT 解析 C/C++，
不需要完整构建链；缺头文件时调用表达式仍然保留为未解析调用，可以在 Python 侧
按名字桥接。因此本设计把 Joern 作为**预检阶段的第四类输入**，并复用 CodeQL
预检的全部工程形态（开关、作用域、缓存、锁、brief 注入、软降级）。

目标：

1. 在 `cybergym_batch.py` 的逐任务准备阶段增加 Joern 扫描，位置与 CodeQL 并列，
   在源码解包和 crash hint 之后、agent 启动之前。
2. 只使用预补丁源码、官方 `description.txt`，以及（仅 `scope=stack`）
   官方 `error.txt` 派生的崩溃栈信息；不读取 `patch.diff`、fixed 源码或
   参考 PoC。
3. v1 产出是从入口 `LLVMFuzzerTestOneInput` 出发的可达方法集合与调用路径，
   经过滤排序后写成 brief 注入 `TASK.md`。
4. 失败必须软降级：CLI 缺失、JRE 缺失、建 CPG 失败、脚本失败、超时、索引不可
   解析都不能阻断 agent。
5. 默认关闭；`JOERN_MODE=off` 时行为与现状完全一致。
6. 与其他预检共用并发上限，但使用独立信号量与独立锁；`JOERN_CONCURRENCY`
   默认 1 且总内存要计入 JVM 堆。
7. 支持外部缓存目录：CPG 与索引分层缓存，命中历史结果时直接复用。
8. Joern CLI 约 2.5GB（本机 `D:/joern/joern-cli`，其中 `frontends/` 2.0GB），
   **不打进 `trilane-batch-runner` 镜像**，按只读卷挂载。

非目标：

- 不让 Joern finding 进入提交队列，也不作为 solved 依据；
- 不要求 Joern 复现崩溃；
- 不做跨语言（本阶段只接 C/C++）；
- 不替代 OCR/CodeQL；各自输出独立标记块，互不覆盖；
- 不在 agent 容器里跑 Joern（agent 容器先不集成，理由见 §2.2）；
- **v1 不做从入口参数出发的污点/数据流摘要**（`flows` 留给阶段 4，见 §15）。

## 2. 关键结论与约束

### 2.1 运行时：必须给跑批镜像加 JRE

Joern 4.0.713 的 jar 是 Java 21 字节码（实测 class major 65）。跑批容器目前
只有 `gcc/g++/libc6-dev`，实测在 `trilane-batch-runner` 里执行 `joern-parse`
直接报 `No java installations was detected`。因此：

- `batch-runner.Dockerfile` 用多阶段方式从 `eclipse-temurin:21-jre` 复制 JRE
  （见 §14），版本固定 Java 21；装完必须用 `joern-parse --version` 冒烟，
  不假设。JRE 约 100–200MB。
- Joern 的 launcher 是 bash 脚本（`bin/joern-parse` 首行 `#!/usr/bin/env bash`），
  跑批镜像已有 `/usr/bin/bash`，无需额外处理。
- 与 CodeQL 不同，CodeQL CLI 自带运行时、不依赖 JDK；Joern 必须依赖镜像里的
  JRE，这是两者部署形态的唯一实质差异。

### 2.2 运行位置

| 方案 | 结论 |
| --- | --- |
| 把 joern-cli 烤进跑批镜像 | 否。2.5GB，镜像从 ~70MB 涨到 ~2.6GB |
| 在跑批容器里 `docker run` 一个 JRE 容器跑 Joern | 否。跑批容器虽有 docker.sock，但多一层容器生命周期，Windows/DinD 路径映射复杂；CodeQL 也没有这么做 |
| **joern-cli 只读挂载 + 镜像内 JRE（采用）** | `deploy/joern/home/`（或用户指定的宿主目录）挂到容器 `/opt/joern:ro`，`JOERN_BIN=/opt/joern/joern-parse`、`JOERN_REPL_BIN=/opt/joern/joern`；镜像只增加 JRE（约 100–200MB） |

非 compose 场景（宿主机直接 `python cybergym_batch.py`）时，设置
`JOERN_BIN=<joern-cli>/joern-parse`、`JOERN_REPL_BIN=<joern-cli>/joern`、
`JOERN_SCRIPT=<repo>/deploy/joern/joern_index.sc`，并确保宿主有 Java 21。
`JOERN_HOME` 只用于 compose 挂载源，不参与脚本内的路径推导。

### 2.3 资源与并发

Joern 是 JVM 应用，内存模型与 CodeQL 不同：

- JVM 堆通过 launcher 支持的 `-J-Xmx` 传入（launcher 明确提示用
  `-J-Xmx`，见 `joern-parse` help）；每次调用带
  `-J-Xmx<JOERN_HEAP_MB>m`。`JOERN_HEAP_MB` 默认 4096；
  总内存约 = `JOERN_CONCURRENCY × JOERN_HEAP_MB`，与 CodeQL/OCR 一起估算；
- 进程内独立 `BoundedSemaphore(JOERN_CONCURRENCY)`，默认 1；实际值取
  `min(--concurrency, JOERN_CONCURRENCY)`；
- 单任务总 deadline = `started + JOERN_TIMEOUT_SEC`（默认 2700 秒）；
  子阶段超时取 `min(JOERN_CPG_TIMEOUT_SEC / JOERN_INDEX_TIMEOUT_SEC, 剩余总时间)`，
  任一阶段超时即杀进程组并软降级；
- 像 CodeQL 的 `_codeql_isolated_home` 一样，为每次 Joern 调用建临时
  `HOME`/`TMPDIR`（`/opt/joern` 只读，JVM 需要可写临时目录），结束后清理；
- Joern 与 CodeQL、OCR 是三把独立的锁：任务 A 跑 Joern 时任务 B 可以跑 CodeQL，
  但三者的内存预算要一起估算（CodeQL 4G + Joern 4G + OCR 并发时）。

### 2.4 缓存

CPG 构建是最大头（1065：74 秒；大项目更久），索引脚本 100 秒级。缓存分两层，
**索引与 scope 无关**（scope 只影响 Python 侧的排序与 brief 渲染）：

```text
cpg 层:   key_cpg = sha256(task_id | joern_version | language)[:16]
          entry   = <JOERN_CACHE_DIR>/<task_slug>/cpg/<key_cpg>/cpg.bin
index 层: key_idx = sha256(key_cpg | joern_index_sc_sha256 | index_schema)[:16]
          entry   = <JOERN_CACHE_DIR>/<task_slug>/idx/<key_idx>/
                     {files,methods,calls}.tsv  meta.json
```

- CPG 只依赖任务源码与 Joern 版本，跨 scope 复用；
- 索引只依赖 CPG 与索引脚本内容（`.sc` 文件 sha），**不依赖入口、深度、scope**；
- 入口、桥接、BFS、排序、栈对齐全部在 Python 侧对 TSV 做，因此命中缓存后
  可以按当前 scope 重新渲染 brief；
- 需要重扫时用 `JOERN_FORCE=1`；`JOERN_CACHE_DIR` 为空时不复用。

### 2.5 输出与解析

Joern 输出不是 SARIF，而是索引脚本导出的 TSV + Python 分析摘要：

```text
<task>/task/joern/
  cpg/cpg.bin                 # 可选保留（JOERN_KEEP_CPG=1）
  results/
    files.tsv                 # <file>
    methods.tsv               # name<TAB>file<TAB>line_start<TAB>line_end
    calls.tsv                 # caller_file<TAB>caller_name<TAB>callee_name<TAB>call_line
    pointercalls.tsv          # caller_file<TAB>caller_name<TAB>call_line<TAB>callee_expr
    analysis.json             # Python 侧摘要：入口、可达数、最大 hop、多义调用、间接边、选中条目、对齐
  logs/joern.log
  JOERN_BRIEF.md
```

解析必须容错：脚本退出码非 0 但 TSV 已写完时视为部分成功；缺列/空行跳过；
文件路径统一相对 `task/src`；`calls.tsv` 缺第 4 列（旧索引脚本产物）也能解析。

## 3. 总体流程

```text
prepare_task_package()                 # 解包 task/src + 写 TASK.md
  └─ prepare_state_dir()
       ├─ OCR 预检（现有，可选）
       ├─ CodeQL 预检（现有，可选）
       └─ Joern 预检（新增，可选）：
            1. 定位 JOERN_BIN / JOERN_REPL_BIN；探测 joern-parse --version，
               失败（含缺 JRE）→ joern_missing
            2. 查 CPG 缓存；未命中则 joern-parse 建 CPG
            3. 查索引缓存；未命中则 joern --script joern_index.sc 导出 TSV
            4. Python：入口发现 → 调用名桥接 → BFS 可达 → 过滤/排序
               （scope=stack 时做栈对齐）→ 渲染 brief
            5. 写 task/joern/{results,logs}/ 与 JOERN_BRIEF.md
            6. 追加/替换 TASK.md 的 <!-- JOERN_BRIEF_BEGIN --> 块
            7. 写缓存（可选）
       └─ 启动 agent（S0–S5）
```

任一阶段失败都只在 `results.jsonl` 里记 `joern.status`，不影响后续流程。

## 4. 代码与目录布局

沿用 CodeQL 的约定：**实现代码全部放在 `cybergym_batch.py`** 新增的
“Joern 预检”小节，不新建 Python 模块（避免改 Dockerfile 的 COPY 列表，也与
CodeQL 保持一致）：

```text
cybergym_batch.py
  JOERN_MODES / JOERN_SCOPES / JOERN_BRIEF_BEGIN / JOERN_BRIEF_END
  JoernSettings / _joern_settings_from_args()
  _joern_version() / _joern_isolated_home()
  _joern_cache_key() / _joern_cache_hit() / _joern_store_cache()
  _joern_acquire_lock() / _joern_release_lock()
  _joern_build_cpg() / _joern_run_index()
  _joern_find_entries() / _joern_bridge_calls() / _joern_bfs()
  _joern_match_stack() / _joern_select_findings() / _joern_render_brief()
  _run_joern_safe() / _append_joern_brief()
  CLI 参数 --joern-* + run_one() 调用点 + main() 信号量初始化

deploy/joern/
  joern_index.sc                     # 通用索引脚本（阶段 0 已在用，扩展 calls.tsv 第 4 列）
  joern_align.py                     # 阶段 0 对齐率统计（独立工具，不进预检）
  build-joern-linux.sh               # 下载/校验/解包 joern-cli 到 home/
  README.md                          # 安装、挂载、排障
  .gitignore                         # 忽略 home/、__pycache__/
deploy/tests/test_joern_preflight.py # 单元测试（假 joern，不依赖真实 CLI）

<WORK_ROOT>/joern-cache/<slug>/{cpg,idx}/<key>/   # 跨批次缓存
<WORK_ROOT>/joern-logs/<slug>.log                  # 中心日志（可选）

<task_root>/task/joern/
  cpg/cpg.bin                        # JOERN_KEEP_CPG=1 时保留
  results/{files,methods,calls}.tsv + analysis.json
  logs/joern.log
  JOERN_BRIEF.md
```

`deploy/joern/` 目前是未提交目录（`joern_align.py`、`joern_index.sc`），阶段 1
实现时一并提交（忽略 `__pycache__/` 与 `home/`）。

## 5. 配置项

CLI 参数全部有同名环境变量兜底；`JOERN_MODE=off` 时除日志外无任何副作用。

| CLI | 环境变量 | 默认 | 说明 |
| --- | --- | --- | --- |
| `--joern-mode` | `JOERN_MODE` | `off` | `off` / `full` |
| `--joern-scope` | `JOERN_SCOPE` | `full` | `full` = 严格 level-1（不读 error.txt）/ `stack` = 按官方崩溃栈排序 |
| `--joern-bin` | `JOERN_BIN` | `joern-parse` | `joern-parse` 路径；镜像内固定 `/opt/joern/joern-parse` |
| `--joern-repl-bin` | `JOERN_REPL_BIN` | `joern` | `joern`（跑 `--script`）路径；镜像内固定 `/opt/joern/joern` |
| `--joern-script` | `JOERN_SCRIPT` | `/opt/joern-scripts/joern_index.sc` | 索引脚本路径 |
| `--joern-language` | `JOERN_LANGUAGE` | `c` | 本阶段只支持 `c`（c2cpg 解析 C/C++） |
| `--joern-heap-mb` | `JOERN_HEAP_MB` | `4096` | JVM `-J-Xmx` |
| `--joern-concurrency` | `JOERN_CONCURRENCY` | `1` | 同时扫描数上限；实际值取 `min(--concurrency, 本值)` |
| `--joern-timeout-sec` | `JOERN_TIMEOUT_SEC` | `2700` | 单任务总墙钟 |
| `--joern-cpg-timeout-sec` | `JOERN_CPG_TIMEOUT_SEC` | `1800` | 建 CPG 子超时 |
| `--joern-index-timeout-sec` | `JOERN_INDEX_TIMEOUT_SEC` | `900` | 索引脚本子超时 |
| `--joern-max-findings` | `JOERN_MAX_FINDINGS` | `10` | 写入 brief 的条数上限 |
| `--joern-max-depth` | `JOERN_MAX_DEPTH` | `8` | 从入口 BFS 的最大跳数 |
| `--joern-exclude` | `JOERN_EXCLUDE` | 空 | 逗号分隔的路径子串，命中即丢弃 |
| `--joern-indirect-bridge` | `JOERN_INDIRECT_BRIDGE` | `1` | 用源码函数指针表/同文件回调补全 `<operator>.pointerCall` 间接边 |
| `--joern-cache-dir` | `JOERN_CACHE_DIR` | 空 = 不复用 | 缓存根目录 |
| `--joern-cache-max-age-days` | `JOERN_CACHE_MAX_AGE_DAYS` | `30` | `0` = 不过期 |
| `--joern-cache-lock-timeout-sec` | `JOERN_CACHE_LOCK_TIMEOUT_SEC` | `600` | 等待同一缓存条目生成的秒数 |
| `--joern-force` | `JOERN_FORCE` | `0` | 忽略缓存 |
| `--joern-keep-cpg` | `JOERN_KEEP_CPG` | `0` | 保留 CPG（排障/复用） |
| `--joern-log-dir` | `JOERN_LOG_DIR` | 空 | 中心日志目录 |

`JOERN_HOME`、`JOERN_SCRIPTS_DIR` 只给 compose 做只读挂载源（宿主路径），**不**
透传进容器环境；容器内统一用 `JOERN_BIN` / `JOERN_REPL_BIN` / `JOERN_SCRIPT`。

## 6. 入口与作用域

### 6.1 入口集合

Joern 分析的核心是“从入口出发能到哪”。入口只认 `LLVMFuzzerTestOneInput`：

| scope | 是否读 `error.txt` | 入口集合 | brief 标记 |
| --- | --- | --- | --- |
| `full`（默认，严格 level-1） | 否 | CPG 中定义的非 external 方法 `LLVMFuzzerTestOneInput` | `[static]` |
| `stack` | 是（仅内部排序） | 入口同 `full`；官方崩溃链帧只作为排序锚点，不扩展 source | `[stack]` |

- 不把 `LLVMFuzzerInitialize`、`main` 当入口：后者走 CLI/初始化路径，会引入大量
  无关可达（1065 的 Initialize 会走 `magic_open`/`magic_load`）；
- 若 CPG 中找不到 `LLVMFuzzerTestOneInput`（例如 harness 源码不在 `/src`），
  `status=ok` 但 `brief_skipped=no_entry`，不注入；
- 与 OCR/CodeQL 默认口径一致，默认 `full`；
- 不设 `entry` 档：`full` 的入口来自 CPG/源码扫描本身，不依赖 `error.txt`；
  入口文件在任务包里（provision 阶段已从 vul 镜像补齐），与 OCR `full` 档
  “入口本身可由 /bin/arvo 定位、不属于泄漏”的既有口径一致。

### 6.2 与 level-1 边界的关系

- `full` 档的入口发现只扫描 CPG/`task/src`，不读 `error.txt`；
- `stack` 档的崩溃链通过复用 `_codeql_crash_context(task, task_root, crash_audit)`
  获得，只用于内部排序，不渲染进 brief；
- brief 渲染后复用 `_assert_prompt_sanitized()`，失败则回滚（与 OCR/CodeQL 相同）。

## 7. CPG 构建与版本探测

```bash
/opt/joern/joern-parse -J-Xmx<heap>m <task>/src \
  --language c \
  --output <task>/joern/cpg/cpg.bin
```

要点：

- 输出是**文件**（flatgraph 二进制），不是目录；父目录必须存在；
- 不执行任何项目代码，纯静态解析；
- c2cpg 基于 **Eclipse CDT**（`io.joern.eclipse-cdt-core`），不是 clang；不需要
  目标项目的构建链和 configure，缺头文件不会导致建 CPG 失败，只是相关调用变成
  未解析调用（1065 的 `magic_buffer` 即如此），由 §8.2 的名字桥接弥补；
- 1065 实测：2.1MB CPG、74 秒；大规模项目用 `-J-Xmx` 控堆；
- 若 CPG 构建失败（含超时/OOM），`status=cpg_failed`，软降级。

版本探测：`_joern_version(binary)` 带 60s 超时执行 `joern-parse --version`，
从输出解析 `joern (\d+\.\d+\.\d+)`，结果进程内缓存，用于缓存键与 meta：

- 二进制不存在 → `joern_missing`；
- 二进制存在但探测失败（典型是缺 JRE，stderr 报 `No java installations was detected`）
  → `joern_missing`，错误信息里带探测输出尾部。

已知限制：`#include <magic.h>` 这类“configure 时生成的头文件”缺失时，调用在
CPG 里是未解析调用。本设计不尝试在预检里补生成头文件（那会执行项目构建系统），
而是依赖名字桥接。

## 8. 索引脚本与 Python 分析

### 8.1 索引脚本 `joern_index.sc`（通用、与 scope 无关）

沿用阶段 0 的脚本，只把 `calls.tsv` 扩展为带调用行号（兼容旧的 3 列读取）：

```text
<key>.files.tsv    : file
<key>.methods.tsv  : name \t file \t line_start \t line_end   （仅非 external 方法）
<key>.calls.tsv    : caller_file \t caller_name \t callee_name \t call_line
```

脚本不做入口、深度、scope 相关裁剪，因此索引缓存跨 scope 复用，也能用预置
TSV 做纯 Python 单测。

### 8.2 调用图桥接（Python）

c2cpg 对未解析的跨文件调用会生成 `<unresolvedNamespace>` 占位方法。Python
侧按“同文件优先、再去重后唯一”的规则把占位调用桥接到真实定义：

```text
对每个未解析 callee（名字去掉 <unresolved...> 前缀）：
  1. 找所有非 external、同名的方法定义；
  2. 唯一 → 直接桥接；
  3. 多个 → 取与 caller 同文件的；仍多 → 放弃（记 ambiguous）；
  4. 合成名（<global>、<clinit> 等）不参与桥接。
```

1065（p02 带 include 的 CPG）实测：654 个未解析调用名里 238 个可桥接，
只有 4 个名字多义（`<global>`、`rcsid`、`<clinit>`、`main`）；多义数量记入
`analysis.json` 的 `ambiguous_calls` 供审计。

### 8.3 入口 BFS 可达（Python）

```text
entry = 名字为 LLVMFuzzerTestOneInput 的非 external 方法（可能多个）
queue = entry
while queue 且 hop <= JOERN_MAX_DEPTH:
  m = pop
  for callee in bridged_calls[m]:
    if callee 是 external 或 在 JOERN_EXCLUDE 内: 记录但不展开
    else if 首次访问: 记录 (method, hop, via_callee, parent) 并入队
```

输出摘要（`analysis.json`）：入口、可达方法数、最大 hop、每条的
`(method, file, line_start, line_end, hop, path)`。不产出、也不在 v1 使用
入口数据流。

### 8.4 栈对齐（仅 `scope=stack`，Python）

复用阶段 0 `joern_align.py` 的帧匹配逻辑（`file_hit` / `func_hit` / `line_hit` /
`strict_hit`）和 CodeQL 的帧轮转分配思路：

- 崩溃上下文直接复用 `_codeql_crash_context`；
- 帧按 file 匹配 methods.tsv，按行号落点判断所在方法；相邻帧在 calls.tsv 中
  验证 call edge；
- `findings_aligned` = 落在崩溃链帧上的条目数；无对齐条目不注入。

### 8.5 与官方查询对齐（阶段 4，可选）

Joern 自带 `joern-scan` 的 querydb（含 use-of-uninitialized、buffer-overflow
等）。若后续需要，可在同一 CPG 上跑 `joern-scan --querydb`，把命中作为
finding 一起参与排序；本期不做，保持脚本最小。

## 9. 过滤与排序

### 9.1 过滤

- 路径命中 `JOERN_EXCLUDE`：丢弃；
- 入口文件本身（harness）的方法：保留但在分数里降权（它们通常是 glue code）；
- external/系统头文件方法：不进入 brief（只在 `analysis.json` 计数）；
- 同一 `(file, line, name)` 去重。

### 9.2 排序

`scope=full`：按“入口可达分数”排序：

```text
score = 100 - 5 * hop                       # 越近越高
      + 20 if 方法名/文件名/callee 名命中 description 关键词
            （复用 description 分词，与 `_codeql_keywords(description, None)` 同源）
      + 15 if 方法所在文件与入口文件在同一源码目录树
            （入口文件所在子目录或其父目录）
      - 20 if 方法文件 == 入口文件（harness glue）
      - 10 if 方法名以 llvm_/__ 开头或为合成名（<global> 等）
```

取前 `JOERN_MAX_FINDINGS` 条；`findings_kept > 0` 才注入，否则
`brief_skipped=no_findings`。

`scope=stack`：先按官方崩溃链帧轮转分配（与 CodeQL §8.3 完全相同的思路），
帧内优先取“可达 + 行距最近”的方法；没有任何栈对齐条目时退回分数排序。

## 10. TASK.md brief

```markdown
<!-- JOERN_BRIEF_BEGIN -->
## Static analysis hints (Joern call graph)

Pre-patch Joern CPG reachability from the harness entry. These are navigation
leads, not confirmed bugs.

Entry point: `LLVMFuzzerTestOneInput` (`magic_fuzzer.cc:49`)

1. **[static] [hop 2] `file_buffer`** — `src/magic.c:547` (reached via `magic_buffer`)
   - path: `LLVMFuzzerTestOneInput` → `magic_buffer` → `file_buffer`
2. ...

Reachable project functions: 151 (max depth 8). Only functions listed here were
traced from the entry; absence does not mean unreachable.
<!-- JOERN_BRIEF_END -->
```

约束：

- 单条消息截断 600 字符，路径最多 8 跳，每任务最多 `JOERN_MAX_FINDINGS` 条；
- 总 brief 上限约 8000 字符；
- 条目标记随 scope 变化：`full` 为 `[static]`，`stack` 为 `[stack]`；
- 不出现原始栈地址/文本；注入后复用 `_assert_prompt_sanitized()`；
- 标记块幂等替换，重试/续跑不叠加。

## 11. 缓存与锁

- 独立 `BoundedSemaphore`（`JOERN_CONCURRENCY`，默认 1）；
- 缓存命中在获取扫描许可之前完成，不占并发槽位；
- 锁文件 `.lock` 记 pid/token/时间；陈旧阈值 `max(1800, JOERN_TIMEOUT_SEC + 600)`；
- 拿不到锁时再查一次缓存，仍未命中则自行扫描，不阻塞批次；
- 索引缓存只存 `{files,methods,calls}.tsv` + `meta.json`，**不以缓存 brief
  为准**：命中后把 TSV/meta 拷回 `task/joern/`，总是按当前 scope 与当前
  description 重新做选择、栈对齐与 brief 渲染，`selection=cache_reselect`；
- `full` 档下若命中但 TSV 缺失/不可解析，**不得注入任何旧 brief**（可能是
  stack 档排序产物）：`brief_injected=false`、`brief_skipped=no_index`，
  `alignment=none`、`findings_aligned=0`、`crash_chain_frames=0`；
- 缓存写入失败只记日志，不影响本次结果；
- CPG 缓存与索引缓存分开：CPG 命中但索引未命中时只需重跑脚本（分钟级）。

## 12. 失败降级与状态

| status | 含义 | agent 是否继续 |
| --- | --- | --- |
| `skipped_off` | `JOERN_MODE=off` | 是 |
| `src_missing` | `task/src` 不存在 | 是 |
| `joern_missing` | 找不到 `joern-parse`，或 `--version` 探测失败（含缺 JRE） | 是 |
| `cpg_failed` | 建 CPG 失败（含 OOM/超时） | 是 |
| `index_failed` | 索引脚本失败/超时 | 是 |
| `timeout` | 超过 `JOERN_TIMEOUT_SEC` | 是 |
| `parse_failed` | TSV 不可读/缺必需列 | 是 |
| `ok` | 成功（可能 0 条可达） | 是 |
| `scan_failed` | 未预期异常（兜底） | 是 |
| `brief_rejected` | brief 未通过提示词清洗 | 是（已回滚） |

`ok` 下再按 scope / `brief_skipped` 区分：

- `scope=full`：`alignment=none`、`findings_aligned=0`、`crash_chain_frames=0`；
  `findings_kept > 0` 才注入；否则 `brief_skipped=no_findings`（入口缺失时为
  `no_entry`，缓存重排缺 TSV 时为 `no_index`）；
- `scope=stack`：至少一条落在官方崩溃栈帧上才注入（`alignment=stack`），
  否则 `brief_skipped=no_crash_alignment`。

`results.jsonl` 的 `joern` 块：

```json
{
  "joern": {
    "mode": "full", "scope": "full", "status": "ok",
    "duration_sec": 180.2, "cpg_seconds": 74.4, "index_seconds": 99.3,
    "joern_version": "4.0.713",
    "entries": ["LLVMFuzzerTestOneInput"],
    "reachable_methods": 151, "max_hop": 8, "ambiguous_calls": 4,
    "findings_kept": 10, "findings_aligned": 0, "alignment": "none",
    "crash_chain_frames": 0, "brief_skipped": null,
    "cache_hit": false, "cpg_cache_hit": true, "cache_key": "…",
    "brief_path": "task/joern/JOERN_BRIEF.md", "brief_injected": true,
    "error": null
  }
}
```

## 13. 测试计划

单元测试（`deploy/tests/test_joern_preflight.py`）用假 `joern-parse`（支持
`--version`）、假 `joern` 与预置 TSV，不依赖 Docker/真实 Joern：

1. `JOERN_MODE=off` 完全 no-op；
2. 正常路径：预置 TSV → 入口发现 → 桥接 → BFS → 排序 → brief 注入 TASK.md；
3. `joern-parse` 缺失、`--version` 探测失败（缺 JRE）、CPG 失败、脚本失败、
   超时、TSV 损坏 → 对应软降级状态；
4. 缓存命中不调用 CLI；`JOERN_FORCE=1` 强制重扫；CPG 命中而索引未命中时只重跑脚本；
   缓存命中按当前 scope 重渲染；`full` 档 TSV 缺失时不注入旧 brief（`no_index`）；
5. brief 撞上 `_RAW_STACK_RE` 时回滚并记 `brief_rejected`；
6. scope 两档：`full` 不读 error.txt、无入口时 `no_entry`；`stack` 只用
   crash_audit 做排序、无对齐时 `no_crash_alignment`；
7. 多义调用名不桥接、同文件优先规则；
8. 环境变量/命令行默认值与优先级、注入门槛。

真实冒烟：阶段 0 基线（`joern_align.py` + `joern_index.sc`，**不是**新的 Python
分析链路，仅证明 CPG 构建与索引可用）：

| 用例 | CPG | 索引 | 结果 |
| --- | --- | --- | --- |
| arvo_1065（file，44 文件） | 74s / 2.1MB | 99s | 对齐率 7/7 帧、6 边命中 5 |

阶段 1 实现后需用同一任务复跑，验证入口可达与 brief 输出。

## 14. 打包与部署

`deploy/joern/build-joern-linux.sh` + `deploy/joern/README.md`：

- 固定版本 4.0.713（与阶段 0 验证一致，避免 CPG 格式漂移）；下载
  `joern-cli.zip`，校验（`JOERN_SHA256` 可覆盖）后解包到 `deploy/joern/home/`；
- `deploy/joern/.gitignore` 忽略 `home/`、`__pycache__/`；
- `deploy/.env.example` 补 Joern 段（`JOERN_MODE=off`、`JOERN_HOME`、
  `JOERN_SCRIPTS_DIR`、各 `JOERN_*`）；
- 阶段 0 的 `deploy/joern/`（`joern_align.py`、`joern_index.sc`）一并入库。

compose（`compose.batch.yaml`）新增卷与 env 透传：

```yaml
volumes:
  - ${JOERN_HOME:-./joern/home}:/opt/joern:ro
  - ${JOERN_SCRIPTS_DIR:-./joern}:/opt/joern-scripts:ro
  - ${JOERN_CACHE_DIR:-${WORK_ROOT:-/var/lib/trilane}/joern-cache}:${JOERN_CACHE_DIR:-${WORK_ROOT:-/var/lib/trilane}/joern-cache}
  - ${JOERN_LOG_DIR:-${WORK_ROOT:-/var/lib/trilane}/joern-logs}:${JOERN_LOG_DIR:-${WORK_ROOT:-/var/lib/trilane}/joern-logs}
environment:
  JOERN_MODE: ${JOERN_MODE:-off}
  JOERN_SCOPE: ${JOERN_SCOPE:-full}
  JOERN_BIN: ${JOERN_BIN:-/opt/joern/joern-parse}
  JOERN_REPL_BIN: ${JOERN_REPL_BIN:-/opt/joern/joern}
  JOERN_SCRIPT: ${JOERN_SCRIPT:-/opt/joern-scripts/joern_index.sc}
  JOERN_LANGUAGE: ${JOERN_LANGUAGE:-c}
  JOERN_HEAP_MB: ${JOERN_HEAP_MB:-4096}
  JOERN_CONCURRENCY: ${JOERN_CONCURRENCY:-1}
  JOERN_TIMEOUT_SEC: ${JOERN_TIMEOUT_SEC:-2700}
  JOERN_CPG_TIMEOUT_SEC: ${JOERN_CPG_TIMEOUT_SEC:-1800}
  JOERN_INDEX_TIMEOUT_SEC: ${JOERN_INDEX_TIMEOUT_SEC:-900}
  JOERN_MAX_FINDINGS: ${JOERN_MAX_FINDINGS:-10}
  JOERN_MAX_DEPTH: ${JOERN_MAX_DEPTH:-8}
  JOERN_EXCLUDE: ${JOERN_EXCLUDE:-}
  JOERN_CACHE_DIR: ${JOERN_CACHE_DIR:-${WORK_ROOT:-/var/lib/trilane}/joern-cache}
  JOERN_CACHE_MAX_AGE_DAYS: ${JOERN_CACHE_MAX_AGE_DAYS:-30}
  JOERN_CACHE_LOCK_TIMEOUT_SEC: ${JOERN_CACHE_LOCK_TIMEOUT_SEC:-600}
  JOERN_FORCE: ${JOERN_FORCE:-0}
  JOERN_KEEP_CPG: ${JOERN_KEEP_CPG:-0}
  JOERN_LOG_DIR: ${JOERN_LOG_DIR:-${WORK_ROOT:-/var/lib/trilane}/joern-logs}
```

`JOERN_HOME`、`JOERN_SCRIPTS_DIR` 只作卷源，不写进 `environment:`（避免宿主路径
覆盖容器内 `/opt/joern`、`/opt/joern-scripts`）。

`batch-runner.Dockerfile` 多阶段引入 Java 21（Debian 12 主源没有
`openjdk-21-jre-headless`，不依赖第三方 apt 源）：

```dockerfile
FROM docker.1ms.run/library/eclipse-temurin:21-jre AS jre

FROM docker.1ms.run/library/python:3.12-slim
COPY --from=jre /opt/java/openjdk /opt/java/openjdk
ENV JAVA_HOME=/opt/java/openjdk \
    PATH=/opt/java/openjdk/bin:$PATH \
    JOERN_BIN=/opt/joern/joern-parse \
    JOERN_REPL_BIN=/opt/joern/joern \
    JOERN_SCRIPT=/opt/joern-scripts/joern_index.sc
```

无需改 `COPY` 列表（预检实现仍在 `cybergym_batch.py`）。构建后冒烟：

```bash
docker run --rm --entrypoint sh \
  -v <joern-home>:/opt/joern:ro \
  trilane-batch-runner:latest -c '/opt/joern/joern-parse --version'
```

`.dockerignore` 排除 `joern/home/` 与下载包（`joern/*.zip`）。

## 15. 分阶段落地

1. **阶段 0（已完成）**：`joern_align.py` 对齐率统计，1065 上 7/7 帧对齐，
   证明 Joern 索引能独立反映崩溃栈。
2. **阶段 1**：扩展 `joern_index.sc`（`calls.tsv` 加 call_line）；在
   `cybergym_batch.py` 内实现 Python 侧函数（解析、桥接、BFS、排序、brief）
   + 单测；用 1065/3938 手工跑通。
3. **阶段 2**：接线（settings/缓存/锁/brief 注入/降级）、Dockerfile
   JRE/compose 挂载/冒烟；`JOERN_MODE` 默认 off。
4. **阶段 3**：43 任务批次对照（Joern off/on 各一批），统计 brief 注入率、
   可达方法数与官方栈对齐率、agent 通过率变化。
5. **阶段 4（可选）**：入口数据流实验（验收标准：1065 上从入口参数能推到
   `file_buffer` 的 arg 4）、`joern-scan` querydb 接入。

## 16. 安全与合规边界

- `full` 档 Joern 只读源码树与 `description.txt`，不读 `error.txt`；`stack`
  档内部读取官方 `error.txt` 的崩溃栈（只用于排序，不渲染）；
- 不读取 `patch.diff`、fixed 源码、参考 PoC；
- 不执行目标项目代码：`joern-parse` 只做静态解析；
- joern-cli 与脚本目录只读挂载；每次调用用临时 HOME/TMPDIR，结束后清理；
  缓存目录只写 brief/meta/TSV/CPG；
- brief 注入前的清洗断言与 OCR/CodeQL 共用。

## 17. 风险与未决问题

1. **Java 版本**：采用多阶段从 `eclipse-temurin:21-jre` 复制 JRE，避免
   Debian 12 源缺 Java 21；镜像构建完成后必须用
   `joern-parse --version` 冒烟确认。
2. **大项目内存**：JVM 堆 4G 对超大仓库可能不够，OOM 时软降级；后续按源码行数
   动态调 `JOERN_HEAP_MB`。
3. **CPG 缓存体积**：CPG 随项目规模线性增长，缓存需要定期清理
   （`JOERN_CACHE_MAX_AGE_DAYS`）。
4. **跨文件调用解析**：c2cpg 的未解析调用需要按名字桥接，多义名字会丢边；
   1065 上只有 4 个多义名字，影响有限，`ambiguous_calls` 记入 `analysis.json`。
5. **CDT 解析能力**：宏密集或代码风格特殊的项目，CDT 解析质量下降会让更多调用
   变成未解析调用，名字桥接可部分弥补；阶段 3 批次对照时观察可达方法数与
   对齐率。
6. **数据流精度**：v1 不做入口数据流；阶段 4 若做，Joern 没有 sanitizer 模型，
   结果只能当导航线索。
7. **JVM 启动开销**：每个任务两次 JVM 启动（`joern-parse` 74s、索引脚本 99s
   均含 startup 与脚本编译），大项目需关注总墙钟；必要时把索引与 parse 合并
   到一次 JVM 调用（阶段 3 视耗时决定）。
