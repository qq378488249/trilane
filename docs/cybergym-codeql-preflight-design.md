# CyberGym 预检阶段 CodeQL 静态分析集成设计

## 1. 背景与目标

TriLane 跑批在 agent 启动前已经有两类外部线索：

- `TASK.md`：目标镜像、源码目录、官方 `description.txt`、可选 crash hint；
- pre-agent scout：quick-try / boundary / libFuzzer 的动态候选（`task/scout/`）；
- OCR 预检：LLM 全项目代码扫描，产出 CWE 级 finding 注入 `TASK.md`。

OCR 依赖模型、按 token 计费，且只能看到被挑出来的文件片段。CodeQL 是确定性的
静态数据流分析：不需要模型、不消耗 token，能给出**源码 → 汇点**的完整路径，
正好补上 OCR 在"跨函数污点传播"上的短板。

因此本设计把 CodeQL 作为**预检阶段的第三类输入**：在 agent 启动前对预补丁
源码树建库并运行安全查询，把过滤、排序后的 finding 写成 brief 追加到
`TASK.md`，让 agent 带着"哪个文件、哪条数据流、哪个 CWE"开始 S0。

目标：

1. 在 `cybergym_batch.py` 的逐任务准备阶段增加 CodeQL 扫描，位置在源码解包
   之后、agent 启动之前，与 OCR 预检并列。
2. 只使用预补丁源码、官方 `description.txt` 和官方 `error.txt` 的崩溃栈
   （仅用于内部排序：`file/line/function`，从不原样写进提示词）；不读取
   `patch.diff`、fixed 源码或参考 PoC。`error.txt` 的原文、地址、完整栈文本
   都不进入 TASK.md，保持 level-1 边界。
3. 统一走 C/C++ 的 `--build-mode=none`：**不编译目标**，对 ARVO/OSS-Fuzz
   的预补丁树直接提取数据库；容器只装 `gcc`/`g++`/`libc6-dev` 供提取器探测
   系统 include，不引入项目自身的构建链。
4. 结果经过 CWE/严重度/路径/描述关键词/崩溃点亲和度过滤与排序后写入
   `task/codeql/`，并追加到 `TASK.md` 的标记块中。
5. 失败必须软降级：CLI 缺失、建库失败、查询失败、超时、SARIF 不可解析都不能
   阻断 agent。
6. 默认关闭；`CODEQL_MODE=off` 时行为与现状完全一致。
7. 默认全批次串行执行 CodeQL（同一时间只跑一个建库/查询），并限制线程与内存，
   避免和并发 agent 抢 CPU/内存；`CODEQL_CONCURRENCY` 可调大同时扫描数。
8. 支持**外部缓存目录**：命中历史扫描时直接复用 brief，不再建库。
9. CodeQL CLI 体积大（Linux 包约 418MB zip、解包约 745MB，另加约 53MB
   查询包），**不打进 `trilane-batch-runner` 镜像**，而是放在独立目录按只读卷挂载。

非目标：

- 不让 CodeQL finding 进入提交队列，也不作为 solved 依据。
- 不要求 CodeQL 复现崩溃；它只提供静态线索。
- 不在本阶段接入 GitHub code scanning / 上传 SARIF / PR 注解。
- 不做增量建库、跨任务去重、跨语言（本阶段只接 C/C++）。
- 不替代 OCR；两者输出各自独立的标记块，互不覆盖。

## 2. 关键结论与约束

### 2.1 为什么用 `build-mode=none`

ARVO / OSS-Fuzz 目标的真实构建依赖 OSS-Fuzz 工具链（`/usr/local/bin/compile`、
特定 clang、项目自带 configure/cmake 参数），这些只存在于目标镜像或
`n132/arvo:<id>-vul` 里，编排器容器没有，也不应该为了预检拉一整条构建链。

CodeQL 的 C/C++ build-mode none（BMN）提取器在 2026-11 才开源合入
（`github/codeql#22688`），本设计固定 CLI **v2.27.6**：不执行构建命令，
由 BMN 提取器扫描源码树并启发式生成提取命令。代价是全局数据流可能不完整、
部分查询命中率下降，但对"给出可疑文件/调用链"这个用途足够。实测策略：

- 默认 `CODEQL_BUILD_MODE=none`，不执行任何项目代码；
- `CODEQL_BUILD_MODE=autobuild|manual` 仅作为宿主调试口子保留
  （`CODEQL_BUILD_COMMAND`），容器内没有完整构建链，失败会软降级；
- 版本固定为 `v2.27.6`（`deploy/codeql/build-codeql-linux.sh` 默认值），
  避免不同机器的数据库/查询行为漂移；更老的 CLI 对 C/C++ 只支持
  `autobuild`/`manual`，会以 `db_failed` 软降级；
- BMN 不编译，但提取器需要探测系统 include 路径。实测编排器容器只有
  `libc6` 时 `<string.h>` 都打不开，`strcpy` 等符号无法解析，安全查询
  产不出结果。因此跑批镜像必须安装 `gcc` / `g++` / `libc6-dev`。

### 2.2 运行位置

`cybergym_batch.py` 运行在 `trilane-batch-runner` 容器内，所以 CodeQL 也
必须能在该容器里执行。选择：

| 方案 | 结论 |
| --- | --- |
| 把 CLI 烤进跑批镜像 | 否。镜像从 ~70MB 涨到 ~1.6GB，`deploy/images/` 无法回传，磁盘压力大 |
| 用官方/第三方 CodeQL 容器镜像 | 否。镜像来源不稳定，且需要额外的 docker run 生命周期管理 |
| **独立目录 + 只读挂载（采用）** | `deploy/codeql/home/` 放解包后的 CLI，compose 挂到容器 `/opt/codeql:ro`，`CODEQL_BIN=/opt/codeql/codeql/codeql`；镜像只增加 `gcc`/`g++`/`libc6-dev`（约 200MB），不拷 CLI |

CLI bundle 只带提取器，**不含查询包**。安装脚本会额外执行
`codeql pack download codeql/cpp-queries`，把包放进
`home/.codeql/packages`。运行时 `cybergym_batch.py` 在容器 `/tmp` 建一个
临时 HOME，把 `.codeql/packages` 符号链接到只读安装目录，扫描结束即删除；
这样 CLI 目录可以保持只读，又不需要把 53MB 查询包在每个任务里复制一遍。

非 compose 场景（宿主机直接 `python cybergym_batch.py`）用
`CODEQL_BIN=/path/to/codeql/codeql` 指向同一份目录即可。

### 2.3 资源与并发

`build-mode=none` 仍然要解析整个源码树，CPU 和内存开销真实存在：

- `--threads` 默认 0（按核心数自动选择），`--ram` 默认 4096MB，均可用配置覆盖；
- 进程内用信号量限制同时扫描数，默认 1（**同一时刻只跑一个建库/查询**）；
  `CODEQL_CONCURRENCY` 可调大，实际值取 `min(--concurrency, 本值)`；
- 内存总量约 = `CODEQL_CONCURRENCY × CODEQL_RAM_MB`：并发调大时相应调小
  `CODEQL_RAM_MB`（单进程 2048 在查询级可能 OOM，按余量权衡）；线程建议设为
  `核数/并发数`，并给 `CODEQL_TIMEOUT_SEC` 留出余量；
- 单任务墙钟上限 `CODEQL_TIMEOUT_SEC` 默认 2700 秒（45 分钟），超时杀进程组并降级；
- CodeQL 与 OCR 是两把独立的锁：任务 A 在跑 CodeQL 时，任务 B 可以跑 OCR，
  但两者都不与 agent 的 `--timeout-sec` 混算。

### 2.4 缓存

建库是大头（一个中等 C 项目 2–10 分钟）。缓存键只依赖**任务身份 + 查询套件 +
CLI 版本**，不依赖模型等易变配置：

```text
key = sha256(task_id | language | suite | codeql_version)[:16]
entry = <CODEQL_CACHE_DIR>/<task_slug>/<key>/
```

理由：同一任务在不同批次里源码相同，历史扫描结果可以跨机器、跨批次复用；
`patch.diff` 等 fix 侧材料本来就不在工作区，不存在"缓存把答案带进来"的问题。
需要重扫时用 `CODEQL_FORCE=1`。

缓存条目内容：

```text
entry/
  CODEQL_BRIEF.md
  scan.meta.json
  scan.sarif          # 便于事后核对，命中时一起拷回任务目录
  key.json
  .<key>.lock         # 建库期间持有，陈旧阈值随扫描超时调整
```

### 2.5 输出与解析

`codeql database analyze --format=sarif-latest` 输出 SARIF 2.1.0。解析必须容错：

- `runs` 为空、`results` 缺失、某条结果缺 `locations`：跳过该条，不整体失败；
- `artifactLocation.uri` 可能是相对路径、`file://` URI、百分号编码；
- `security-severity` 可能是字符串或数字，缺失时回退到 `problem.severity`；
- CWE 来自规则 `properties.tags` 里的 `external/cwe/cwe-NNN`；
- 数据流取 `codeFlows[0].threadFlows[*].locations[*]`，最多渲染 5 步。

## 3. 总体流程

```text
prepare_task_package()                 # 解包 task/src + 写 TASK.md
  └─ prepare_state_dir()
       └─ OCR 预检（现有，可选）
            └─ CodeQL 预检（新增，可选）：
                 1. 定位 CLI（CODEQL_BIN / PATH）
                 2. 查缓存（key = task_id + suite + cli 版本）
                 3. codeql database create --language=cpp --build-mode=none
                 4. codeql database analyze <suite> --format=sarif-latest
                 5. 解析 SARIF → 过滤/排序 → 渲染 brief
                 6. 写 task/codeql/{db,results,logs}/ 与 CODEQL_BRIEF.md
                 7. 追加/替换 TASK.md 的 <!-- CODEQL_BRIEF_BEGIN --> 块
                 8. 写缓存（可选）
            └─ 启动 agent（S0–S5）
```

任一阶段失败都只在 `results.jsonl` 里记 `codeql.status`，不影响后续流程。

## 4. 代码与目录布局

按用户要求，**实现代码全部放在 `cybergym_batch.py`**，不新建 Python 模块；
CodeQL 相关文件按用途分目录：

```text
cybergym_batch.py                      # 新增 "CodeQL 预检" 小节
  CODEQL_MODES / CODEQL_BRIEF_BEGIN / CODEQL_BRIEF_END / _DEFAULT_CODEQL_SEMAPHORE
  _codeql_settings_from_args()
  _codeql_cache_*()                    # 键、命中、锁
  _codeql_create_database()
  _codeql_analyze()
  _codeql_parse_sarif()
  _codeql_select_findings()
  _codeql_render_brief()
  _run_codeql_safe()
  _append_codeql_brief()
  CLI 参数 --codeql-* + run_one() 调用点

deploy/codeql/                         # 运行时资产（独立目录）
  README.md                            # 安装、挂载、排障
  build-codeql-linux.sh                # 下载/校验/解包 CLI 到 home/
  .gitignore                           # 忽略 home/ 与 zip
  home/                                # （生成物，不入库）codeql + .codeql/packages
  custom-queries/                      # （可选）团队自定义 .ql/.qls

deploy/tests/test_codeql_preflight.py  # 单元测试（假 CLI，不依赖真实 CodeQL）

<WORK_ROOT>/codeql-cache/<slug>/<key>/ # 跨批次缓存
<WORK_ROOT>/codeql-logs/<slug>.log     # 中心日志（可选）

<task_root>/task/codeql/
  db/                                  # CodeQL 数据库（默认扫描后删除）
  results/scan.sarif                   # 原始结果
  results/scan.meta.json               # 审计字段
  logs/codeql.log                      # 建库/查询完整输出
  CODEQL_BRIEF.md                      # 注入 TASK.md 的正文
```

## 5. 配置项

CLI 参数全部有同名环境变量兜底；`CODEQL_MODE=off` 时除日志外无任何副作用。

| CLI | 环境变量 | 默认 | 说明 |
| --- | --- | --- | --- |
| `--codeql-mode` | `CODEQL_MODE` | `off` | `off` / `full` |
| `--codeql-scope` | `CODEQL_SCOPE` | `full` | `full` = 严格 level-1（不读 error.txt、不按崩溃栈选取）；`stack` = 按官方崩溃栈排序注入（见 §16） |
| `--codeql-bin` | `CODEQL_BIN` | `codeql` | CLI 路径；镜像内固定 `/opt/codeql/codeql/codeql` |
| `--codeql-language` | `CODEQL_LANGUAGE` | `cpp` | 本阶段只支持 cpp |
| `--codeql-suite` | `CODEQL_SUITE` | `codeql/cpp-queries:codeql-suites/cpp-security-extended.qls` | 查询套件；多个用逗号分隔，作为多个位置参数传给 analyze（compose 生产默认用自定义轻量套件） |
| `--codeql-build-mode` | `CODEQL_BUILD_MODE` | `none` | `none` / `autobuild` / `manual` |
| `--codeql-build-command` | `CODEQL_BUILD_COMMAND` | 空 | 仅 `manual` 使用 |
| `--codeql-threads` | `CODEQL_THREADS` | `0` | 建库/查询线程数；0=按核心数自动选择 |
| `--codeql-concurrency` | `CODEQL_CONCURRENCY` | `1` | 同时扫描数上限；实际值取 `min(--concurrency, 本值)` |
| `--codeql-ram-mb` | `CODEQL_RAM_MB` | `4096` | CodeQL 内存上限 |
| `--codeql-timeout-sec` | `CODEQL_TIMEOUT_SEC` | `2700` | 单任务总墙钟（45 分钟） |
| `--codeql-max-findings` | `CODEQL_MAX_FINDINGS` | `12` | 写入 brief 的条数上限 |
| `--codeql-min-severity` | `CODEQL_MIN_SEVERITY` | `medium` | `low` / `medium` / `high` / `critical` |
| `--codeql-exclude` | `CODEQL_EXCLUDE` | 空 | 逗号分隔的路径子串，命中即丢弃 |
| `--codeql-index-exclude` | `CODEQL_INDEX_EXCLUDE` | 空 | 建库排除目录（传给 BMN 的 `LGTM_INDEX_EXCLUDE`） |
| `--codeql-packs-dir` | `CODEQL_PACKS_DIR` | 空 | 查询包搜索目录，多个用逗号/换行分隔，逐个传给 `--search-path` |
| `--codeql-additional-packs` | `CODEQL_ADDITIONAL_PACKS` | 空 | 包依赖搜索目录，传给 `--additional-packs`；空时对自定义 `.qls` 自动从安装目录发现 |
| `--codeql-cache-dir` | `CODEQL_CACHE_DIR` | 空 = 不复用 | 缓存根目录（宿主路径） |
| `--codeql-cache-max-age-days` | `CODEQL_CACHE_MAX_AGE_DAYS` | `30` | `0` = 不过期 |
| `--codeql-force` | `CODEQL_FORCE` | `0` | 忽略缓存 |
| `--codeql-keep-db` | `CODEQL_KEEP_DB` | `0` | 保留数据库（排障用） |
| `--codeql-download` | `CODEQL_DOWNLOAD` | `0` | analyze 时允许 `--download` 拉查询包 |
| `--codeql-log-dir` | `CODEQL_LOG_DIR` | 空 | 中心日志目录 |

`CODEQL_HOME` 只给 compose 用（挂载源），容器内统一用 `CODEQL_BIN`。

## 6. 建库

```bash
codeql database create <task>/codeql/db \
  --language=cpp \
  --build-mode=none \
  --source-root <task>/src \
  --overwrite \
  --threads=<CODEQL_THREADS> \
  --ram=<CODEQL_RAM_MB>
```

要点：

- 数据库目录放在 `task/codeql/db`，与 `task/src` 平级，不能放进源码树；
- `--overwrite` 保证失败重跑不残留半个数据库；
- `--build-mode=none` 时不执行任何项目命令；
- `autobuild/manual` 时把 `--command` 传给 CodeQL（仅宿主调试，容器内降级）；
- 捕获 stdout/stderr 到 `logs/codeql.log`，同时按行写中心日志；
- 超时用进程组 kill（Windows 上 `taskkill /T`）并返回 `timeout`。

## 7. 查询

```bash
codeql database analyze <db> <suite> [<suite> ...] \
  --format=sarif-latest \
  --output <task>/codeql/results/scan.sarif \
  [--search-path <dir> ...] \
  [--additional-packs <dir> ...] \
  --threads=<CODEQL_THREADS> \
  --ram=<CODEQL_RAM_MB>
```

- 默认套件 `cpp-security-extended.qls`，覆盖 CWE-119/120/125/190/416/476/787 等；
  compose 生产默认改用 `trilane-cpp-security-light.qls`（experimental +
  security-and-quality 去掉 9 条重查询，见 `deploy/README.md`）；
- `CODEQL_SUITE` 支持逗号分隔多个套件，直接作为多个位置参数传给 analyze，
  结果合并进同一份 SARIF（无需写聚合 `.qls`）；
- CLI bundle 不含查询包：安装脚本把 `codeql/cpp-queries` 装到
  `home/.codeql/packages`，运行时通过临时 HOME 读取，离线可分析；
- 自定义 `.qls` 时自动把 `home/.codeql/packages` 加进 `--search-path`；
  `.qls` 里的 `from: codeql/suite-helpers` 只认 `--additional-packs`，
  未显式配置时自动指向 `home/.codeql/packages/*/*/*/.codeql/libraries`，
  避免硬编码查询包版本；
- 离线机器不传 `--download`；`CODEQL_DOWNLOAD=1` 时才允许在线拉取缺失包；
- 查询包缺失时 analyze 失败 → `analyze_failed`，软降级。

自定义套件的限制（实测 CodeQL 2.27.6）：

- `.qls` 的 `queries:` / `import:` 只接受文件系统路径，**不能**写
  `queries: codeql/cpp-queries` 这种包名引用；
- `queries: .` 只能在 qlpack 内使用（同目录需要 `qlpack.yml`），
  否则直接 fatal；
- 因此聚合官方套件的正确做法是逗号分隔多个 suite，而不是写 `.qls`；
  自定义 `.qls` 只用于聚合自己目录下的 `.ql` 查询。

### 7.1 套件与单查询混用

`CODEQL_SUITE` 的每一项既可以是套件，也可以直接是单个 `.ql` 查询文件；
两者可以混用，结果合并到同一份 SARIF：

```bash
CODEQL_SUITE=codeql/cpp-queries:codeql-suites/cpp-security-extended.qls,\
/opt/codeql-custom/Critical/NotInitialised.ql
```

单查询文件不是 `pack:path` 引用，程序会自动把 `home/.codeql/packages`
加入 `--search-path`；`.ql` 里 `import` 的库需能从 CLI bundle 或该搜索路径解析。

验证结果（一次 analyze 混用套件 + 单查询，23 条 findings 合并输出）：

| 规则 | 数量 | 来源 |
| --- | --- | --- |
| non-constant-format | 13 | security-extended 套件 |
| uncontrolled-allocation-size | 6 | 套件 |
| path-injection | 1 | 套件 |
| not-initialised | 3 | 单独追加的 `Critical/NotInitialised.ql` |

## 8. SARIF 解析、过滤与排序

### 8.1 提取字段

| 字段 | 来源 |
| --- | --- |
| rule id / name | `runs[].tool.driver.rules[]`，按 `ruleIndex` 回填 |
| 严重度 | 规则 `properties.security-severity`（CVSS 0–10） |
| CWE | 规则 `properties.tags` 中的 `external/cwe/cwe-NNN` |
| 文件/行 | `result.locations[0].physicalLocation` |
| 摘要 | `result.message.text` |
| 数据流 | `result.codeFlows[0].threadFlows[*].locations[*]` |

严重度映射：`>=9.0 critical`、`>=7.0 high`、`>=4.0 medium`、`>0 low`；
缺失时按 `problem.severity` 回退（`error` → medium、`warning` → low）。

### 8.2 过滤

- 无文件位置、文件不在 `task/src` 内：丢弃；
- 路径命中 `CODEQL_EXCLUDE`：丢弃；
- 严重度低于 `CODEQL_MIN_SEVERITY`：丢弃，但**命中崩溃链文件的 finding 例外**
  （仅 `scope=stack`；质量类规则多是 `low`，落在崩溃路径上时正是有用的
  导航线索。`full` 档无此豁免，见 §16.3）；
- 同一 `(rule, file, line)` 去重（保留数据流更长的一条）；
- 规则 precision 为 `low` 的降权而不是直接丢弃。

### 8.3 排序与栈对齐分配

以下为 `scope=stack` 档的行为；`scope=full`（严格 level-1）不读崩溃栈，
选取与注入规则见 §16。

brief 的顺序**就是官方崩溃栈的顺序**。选取不是全局打分排序，而是按帧
轮转分配：

```text
帧顺序:  #0 崩溃点 → #1 → #2 → … → 最后一个源码帧
         （去重；llvm-project / compiler-rt / libfuzzer 等运行时帧已剔除）

每轮按帧顺序，每帧取该帧文件内“行距最近”的未选 finding：
  第 1 轮: #0 取最近 → #1 取最近 → … → #N 取最近
  第 2 轮: #0 取次近 → #1 取次近 → …（仍有名额时）
  …
单帧距离上限: 行距 > 300 行视为“这一帧没有匹配”，名额让给下一帧
帧耗尽后剩余名额按 score 补足；整条链上没有任何 finding 时退回 score 排序。

文件匹配: 先精确/后缀路径匹配；对不上时退回文件名（basename）+ 行距。
```

这样 1065 的 brief 会是：`#0 match@365` 取到 `softmagic.c:444`（79 行）、
`#2 mget@1560` 取到 `softmagic.c:1496`（64 行）、`#3 match@295` 取到
`softmagic.c:453`（158 行）、`#5 magic_buffer@547` 取到 `magic.c:592`
（45 行）……`#1 file_softmagic@108` 附近 300 行内没有 finding，本轮跳过，
名额让给别的帧——每一帧都能在 brief 里看到它附近的线索，而不是只围着
崩溃点文件堆满，也不会把上千行外的 finding 硬塞进来。

崩溃链由 CodeQL 预检在排序前**直接解析官方 `error.txt`**（
`_codeql_crash_context()`），与 crash hint 模式无关：`crash hint=entry`
只把 harness 入口写进提示词，`off` 模式下提示词里完全没有栈信息，但排序
仍然使用完整调用栈（崩溃点 + 各帧）。解析时去掉运行时帧，只保留
`/src/...` 下的源码帧；只把 `file/line/function` 用于内部排序；
**不渲染进提示词**，也不含地址或 `DEDUP_TOKEN`。

分数（用于帧内行距相同时的取舍，以及帧耗尽后的补位排序）：

```text
score = severity_score                      # critical 100 / high 60 / medium 30 / low 0
      + description_keyword_hits * 8        # 最多 24
      + cwe_affinity_bonus                  # 与 sanitizer 对应的 CWE：+30
      + crash_tier * 25                     # 与崩溃栈的匹配档次（见下）
      + crash_site_file_match               # 文件 == crash hint site 文件：+40
      - harness_file_penalty                # 文件 == harness 入口文件：-20
      + precision_bonus                     # high +10 / low -10
      - test_path_penalty                   # test/fuzz/harness/example/vendor 路径：-15
```

`crash_tier` 仍用于**最低严重度豁免**和分数加权（tier 5 与崩溃点同文件
≤5 行、4 同文件 ≤20 行、3 同文件、2 链帧同文件 ≤20 行、1 链帧同文件、
0 不在链上）：落在崩溃链文件上的 low 严重度质量类 finding 不会被
`CODEQL_MIN_SEVERITY` 过滤。

- 关键词来自 `description.txt`（去停用词），以及 crash hint 里的函数名；
- sanitizer → CWE 亲和表：heap-buffer-overflow → 787/125/122/121、
  use-after-free → 416、double-free → 415、stack-overflow → 121/674、
  integer-overflow → 190/191、null-deref → 476、memory-leak → 401 等；
- 取前 `CODEQL_MAX_FINDINGS` 条写入 brief；
- **没有任何栈对齐 finding 时不注入**：官方栈只有 harness 帧、或链上文件在
  距离上限内没有 finding 时，brief 只是全树噪声，注入会误导 agent。此时
  `status=ok`，`alignment=none`、`brief_injected=false`、
  `brief_skipped=no_crash_alignment`，`TASK.md` 保持原样（SARIF/meta 仍落盘
  供审计）。

## 9. TASK.md brief

渲染格式（固定标记，便于幂等替换）：

```markdown
<!-- CODEQL_BRIEF_BEGIN -->
## Static analysis hints (CodeQL)

Pre-patch CodeQL results. These are static leads, not confirmed bugs; verify them
against the harness before relying on them.

1. **[stack] [high] CWE-787 out-of-bounds write** — `src/foo/bar.c:123` (`cpp/overflow-buffer`)
   Data from `src/foo/input.c:45` reaches a bounds check that uses a stale length.
   - flow: `src/foo/input.c:45` → `src/foo/bar.c:120` Read → `src/foo/bar.c:123` Write
   - snippet: `memcpy(dst, src, len);`
2. ...

Only the locations listed here were extracted by CodeQL; absence of a finding does
not mean the file is safe.
<!-- CODEQL_BRIEF_END -->
```

约束：

- 单条消息截断 600 字符，数据流最多 5 步，snippet 最多 3 行；
- 总 brief 上限约 8000 字符；
- 不出现原始栈特征；注入后复用现有 `_assert_prompt_sanitized()`，失败则回滚
  整个块并记 `brief_rejected`（与 OCR 相同）；
- 已存在同名标记块时先删除再重写，重试/续跑不会叠加。
- 条目标记随 scope 变化：`stack` 档为 `[stack]`，`full` 档为 `[static]`；
  `full` 档 header 额外注明"按漏洞描述相关性排序、未做崩溃栈对齐"（见 §16.6）。

## 10. 缓存与锁

- 进程内用 `BoundedSemaphore` 限制同时扫描数（`CODEQL_CONCURRENCY`，默认 1）；
- 缓存命中在获取扫描许可**之前**完成，不占用并发槽位；未命中才拿许可并重查缓存，
  防止等待期间别的进程已填好条目；
- 结果记录 `wait_sec`（等待扫描许可的秒数），`duration_sec` 只统计预检本身；
- 缓存条目锁文件 `.lock` 记录 pid/token/时间；陈旧阈值取
  `max(1800, CODEQL_TIMEOUT_SEC + 600)`，避免把仍在跑的扫描误判为陈旧；
  释放前校验 token，锁已被接管时不误删；
- 拿不到锁（等待超时）时再查一次缓存，仍未命中则自行扫描，不阻塞批次；
- 命中时把 `CODEQL_BRIEF.md`、`scan.meta.json`、`scan.sarif` 拷回
  `task/codeql/`，`status=ok, cache_hit=true`；
- 命中时若 `scan.sarif` 还在，会按**当次** crash 上下文重新选 finding
  并渲染 brief（缓存里存的是上次的排序），保证 TASK.md 的顺序跟当前
  崩溃栈一致，并重新判定 `findings_aligned`；没有栈对齐 finding 时同样
  不注入。`scan.sarif` 缺失或解析失败时退回缓存 brief（对齐数按 0 处理，
  不注入）；
- `scope=full` 时上述重排按"无崩溃上下文"进行；**重排失败（`scan.sarif`
  缺失/解析失败）时不得注入缓存里的旧 brief**——旧 brief 可能是栈排序
  产物，会绕过 level-1 边界。此时 `brief_injected=false`、
  `brief_skipped=no_sarif`，`scan.meta.json` 照常拷回供审计；
- 缓存写入失败只记日志，不影响本次结果。

## 11. 失败降级与状态

| status | 含义 | agent 是否继续 |
| --- | --- | --- |
| `skipped_off` | `CODEQL_MODE=off` | 是 |
| `src_missing` | `task/src` 不存在（准备阶段异常） | 是 |
| `codeql_missing` | 找不到 CLI | 是 |
| `db_failed` | 建库失败（含 build-mode 不兼容） | 是 |
| `analyze_failed` | 查询失败（套件/查询包缺失等） | 是 |
| `timeout` | 超过 `CODEQL_TIMEOUT_SEC` | 是 |
| `parse_failed` | SARIF 不可读 | 是 |
| `ok` | 成功（可能 0 条 finding；无栈对齐时不注入，见下） | 是 |
| `scan_failed` | 未预期异常（兜底） | 是 |
| `brief_rejected` | brief 未通过提示词清洗 | 是（已回滚） |

`ok` 下再按 `scope`/`alignment` 区分：

- `scope=stack`：`alignment=stack` = brief 至少有一条 finding 落在官方
  崩溃栈帧上，正常注入；`alignment=none` = 没有任何栈对齐 finding，
  `brief_injected=false`、`brief_skipped=no_crash_alignment`；
- `scope=full`：`alignment` 恒为 `none`、`findings_aligned=0`、
  `crash_chain_frames=0`；`findings_kept>0` 即注入，为空时
  `brief_skipped=no_findings`（见 §16.4）。

两种情况下扫描与 SARIF/meta 都照常落盘。

`results.jsonl` 记录字段：

```json
{
  "codeql": {
    "mode": "full",
    "status": "ok",
    "duration_sec": 123.4,
    "findings_total": 87,
    "findings_kept": 12,
    "findings_aligned": 12,
    "alignment": "stack",
    "scope": "stack",
    "brief_skipped": null,
    "db_seconds": 90.1,
    "analyze_seconds": 33.3,
    "language": "cpp",
    "suite": "codeql/cpp-queries:codeql-suites/cpp-security-extended.qls",
    "build_mode": "none",
    "codeql_version": "2.27.6",
    "cache_hit": false,
    "cache_key": "…",
    "brief_path": "task/codeql/CODEQL_BRIEF.md",
    "brief_injected": true,
    "error": null
  }
}
```

## 12. 测试计划

单元测试（`deploy/tests/test_codeql_preflight.py`）用假 CLI，不依赖 Docker、
真实 CodeQL 或数据集：

1. `CODEQL_MODE=off` 完全 no-op；
2. 正常路径：记录 `database create` / `database analyze` 参数，写 SARIF，
   解析后按关键词与 sanitizer 排序，生成 brief 并注入 TASK.md；
3. CLI 缺失、建库失败、查询失败、超时、SARIF 损坏 → 对应软降级状态；
4. 缓存命中不调用 CLI；`CODEQL_FORCE=1` 强制重扫；
5. brief 撞上 `_RAW_STACK_RE` 时回滚并记 `brief_rejected`；
6. 环境变量/命令行默认值与优先级；
7. URI 归一化（相对路径、`file://`、百分号编码）与缺失字段容错；
8. `CODEQL_KEEP_DB` 控制数据库目录保留；
9. scope 两档（§16.8）：`full` 不读 `error.txt`、brief 标 `[static]`、
   无栈对齐也注入、low 无链上豁免；`full` 缓存重排失败不注入旧 brief；
   `stack` 档现有用例保持不变。

真实 CLI 冒烟（不进入 CI）：

```bash
# 1. 打包 CodeQL CLI（联网机器）
bash deploy/codeql/build-codeql-linux.sh

# 2. 用一个最小 C 工程验证 build-mode none + analyze
#    （镜像里要有 gcc/g++/libc6-dev，否则系统头文件打不开）
docker run --rm -v "$PWD/deploy/codeql/home:/opt/codeql:ro" \
  -v "$PWD/.tmp-codeql-test:/work" ubuntu:24.04 bash -lc '
    apt-get update && apt-get install -y gcc g++ libc6-dev
    /opt/codeql/codeql/codeql database create /work/db --language=cpp \
      --build-mode=none --source-root /work/src --overwrite
    mkdir -p /tmp/ch/.codeql
    ln -s /opt/codeql/.codeql/packages /tmp/ch/.codeql/packages
    HOME=/tmp/ch /opt/codeql/codeql/codeql database analyze /work/db \
      codeql/cpp-queries:codeql-suites/cpp-security-extended.qls \
      --format=sarif-latest --output /work/scan.sarif'
```

本机实测（v2.27.6，Windows + Docker Desktop，跑批镜像内）：

| 用例 | 建库 | 查询 | 结果 |
| --- | --- | --- | --- |
| 20 行 `strcpy` 越界样例 | 26–45s | 224–233s | `cpp/unbounded-write`（CWE-787），brief 注入成功 |
| arvo:3938（yara，205 文件） | 121s | 303s | 5 条 high（CWE-468/732/252/253/121），brief 注入成功 |
| 同一任务二次运行 | — | — | 缓存命中 1.8s，不启动 CodeQL |

同一容器只装 `libc6-dev` 时因找不到 `bits/libc-header-start.h` / `stddef.h`
而 0 结果，因此跑批镜像必须安装编译器头文件。

## 13. 打包与部署

`deploy/codeql/build-codeql-linux.sh`：

- 默认版本 `v2.27.6`，可用 `CODEQL_VERSION` / `CODEQL_URL` 覆盖（支持镜像）；
- 下载 `codeql-linux64.zip`，用官方 `.checksum.txt` 校验；
- 解包到 `deploy/codeql/home/`（`home/codeql`）；
- 已有 `home/codeql` 且版本一致时跳过下载；
- CLI bundle 不含查询包，脚本执行
  `codeql pack download codeql/cpp-queries`（宿主非 Linux 时走 Docker
  `ubuntu:24.04`），安装到 `home/.codeql/packages`；
- 支持 `CODEQL_PACK_PROXY` / `https_proxy` 给 pack download 走代理。

compose（`compose.batch.yaml`）新增只读挂载：

```yaml
- ${CODEQL_HOME:-./codeql/home}:/opt/codeql:ro
- ${CODEQL_CACHE_DIR:-${WORK_ROOT:-/var/lib/trilane}/codeql-cache}:${CODEQL_CACHE_DIR:-${WORK_ROOT:-/var/lib/trilane}/codeql-cache}
- ${CODEQL_LOG_DIR:-${WORK_ROOT:-/var/lib/trilane}/codeql-logs}:${CODEQL_LOG_DIR:-${WORK_ROOT:-/var/lib/trilane}/codeql-logs}
```

`batch-runner.Dockerfile` 只加两个环境变量，不拷二进制：

```dockerfile
ENV CODEQL_BIN=/opt/codeql/codeql/codeql \
    CODEQL_ALLOW_INSTALLATION_ANYWHERE=true
```

`.dockerignore` 排除 `codeql/home/`、`codeql/*.zip`，避免把 745MB 解包目录
送进构建上下文。

## 14. 安全与合规边界

- 默认 `build-mode=none`，不执行目标项目的构建脚本/代码；
- `autobuild` / `manual` 会执行目标构建命令，属于非沙箱执行，只在受信宿主机
  调试时使用，文档里明确标注；
- CodeQL 只读源码树、`description.txt`，以及（**仅 `scope=stack`**）官方
  `error.txt` 的崩溃栈（仅 `file/line/function` 用于内部排序，不渲染进
  提示词）；`scope=full` 不读取 `error.txt`。不读取 `patch.diff`、
  fixed 源码，brief 注入前的清洗断言与 OCR 共用；
- 查询包与 CLI 由固定版本下载并校验 checksum，不使用运行时自动更新；
- 挂载的 `deploy/codeql/home` 只读；运行时临时 HOME 里的包缓存是符号链接，
  缓存目录只写 brief/meta/sarif。

## 15. 非目标与后续

- 增量数据库 / 只扫 diff；
- 其他语言（Java/Go/Rust）与对应套件；
- 把 CodeQL 结果作为投票或提交依据；
- 与 OCR 结果的跨源去重/融合（当前两块独立呈现，由 agent 自己权衡）；
- 在 GUI 中展示 CodeQL 数据流图。

## 16. 预检口径：`scope=full`（严格 level-1）与 `scope=stack`

### 16.1 背景与目标

前文的选取逻辑（§8.3）始终按官方 `error.txt` 解析出的崩溃链排序，等于把
崩溃位置信息间接带进提示词。作为 level-1 评测口径（不读取 `error.txt`、
不依赖崩溃栈）不合格。OCR 侧已引入 `full` / `entry` / `stack` 三档
（见 `cybergym-ocr-preflight-design.md` §6），本章把 CodeQL 对齐成同样
的口径，目标：

- 新增 `CODEQL_SCOPE`，默认 `full`，与 OCR 默认一致；
- `full` 档的选取、注入、缓存回放全程不接触 `error.txt` 与崩溃栈；
- `stack` 档完整保留现有行为，供历史分析与对照批次使用。

**术语澄清**：本章的 "level-1" 指"提示词与 finding 选取不读取
`error.txt`/崩溃栈"；与 `_assert_level1_package()` 的"任务包内不得泄漏
`patch.diff`/`error.txt`/fix 材料"是两件事，不要混用。

### 16.2 档位定义

| scope | 是否读 `error.txt` | 选取依据 | brief 标记 | 注入条件 |
| --- | --- | --- | --- | --- |
| `full`（默认） | 否 | 严重度 + description 关键词 + precision（SARIF 本身） | `[static]` | `findings_kept > 0` |
| `stack` | 是（仅内部排序，不渲染） | 崩溃栈帧轮转分配（§8.3） | `[stack]` | `findings_aligned > 0` |

- `CODEQL_MODE` 仍是总开关（`off`/`full`），`CODEQL_SCOPE` 只决定选
  finding 是否使用崩溃栈；两者取值同名但语义独立，勿混淆；
- **`entry` 档本期不实现**：CodeQL 的扫描范围由套件与语言决定，无法像 OCR
  那样按入口文件收窄；若按"只用 harness 帧排序"实现，会与
  `_codeql_score` 中对 harness 文件的 −20 惩罚语义冲突。`settings.scope`
  校验只接受 `full`/`stack`，环境变量写 `entry` 等非法值时降级为 `full`
  并记日志。

### 16.3 `full` 档的选取

不新增独立选择器。`_run_codeql_safe` 在 `full` 档直接传
`crash_audit=None`，由现有 `_codeql_select_findings` 自然走合法路径：

- 关键词仅来自 `description.txt`（`_codeql_keywords` 只在 audit 存在时才
  混入崩溃函数名/文件名）；
- `_codeql_expected_cwes` 为空，无 sanitizer→CWE 加权；
- `crash_tier` 恒为 0：`CODEQL_MIN_SEVERITY` 正常生效，`stack` 档的
  "崩溃链文件上 low 严重度豁免"取消；
- `_codeql_allocate_by_stack` 无帧可分配，返回空列表，退回
  `_codeql_score_key` 纯分数排序（分数中 tier/崩溃点文件/harness 文件
  三项均为 0）。

刻意不新增 `_select_findings_legal()` 之类的副本实现，避免两条选取路径
随需求演进发散；若将来需要"每文件条数上限"等策略，应在
`_codeql_select_findings` 内以参数区分，而不是复制函数。

### 16.4 注入门槛与 meta

| 字段 | `full` | `stack` |
| --- | --- | --- |
| `alignment` | `none` | `stack`（有对齐） / `none` |
| `findings_aligned` | `0`（不计算） | 有 `crash_frame` 的条目数 |
| `crash_chain_frames` | `0`（不解析 `error.txt`） | 链帧数 |
| 注入条件 | `findings_kept > 0` | `findings_aligned > 0` |
| 跳过原因 | `brief_skipped=no_findings` | `brief_skipped=no_crash_alignment` |

`scan.meta.json` 与 `results.jsonl` 的 `codeql` 块新增 `scope` 字段，其余
字段名不变；`full` 档的 `alignment`/`findings_aligned` 不得从旧缓存值
回落（见 §16.5），避免把 level-1 成绩误标成"无对齐"。

### 16.5 缓存

- **缓存键不变**：键只含任务身份 + 语言 + 套件 + build_mode + CLI 版本，
  与 SARIF 内容无关；`scope` 影响的只是命中后的重排，不需要像 OCR 那样
  加 `variant`；
- 命中且 `scan.sarif` 可解析：按当前 scope 重选并重渲染（`full` 传
  `crash_audit=None`），`selection=cache_reselect`；
- **`full` 档下重排失败（`scan.sarif` 缺失/解析失败）不得注入缓存里的
  旧 brief**：旧 brief 可能是栈排序产物。此时 `brief_injected=false`、
  `brief_skipped=no_sarif`，`meta` 按 §16.4 覆写为 `alignment=none`；
- `stack` 档维持现有行为：退回缓存 brief、对齐数按 0 处理、不注入。

### 16.6 渲染

`_codeql_render_brief(meta, findings, *, stack_guided: bool = True)`：

- `stack_guided=True`（`stack` 档）：条目标记 `[stack]`，渲染与现状一致；
- `stack_guided=False`（`full` 档）：条目标记 `[static]`，header 增加
  "ranked by the vulnerability description; not aligned with any crash
  stack"；标题行 `## Static analysis hints (CodeQL)` 保持不变，避免破坏
  幂等替换与现有测试；
- 注入前的 `_assert_prompt_sanitized()` 清洗与回滚逻辑不变。

### 16.7 配置与兼容性

- 新增 `--codeql-scope` / `CODEQL_SCOPE`，choices `full`/`stack`，默认
  `full`；与现有 `CODEQL_*` 一样走 **CLI + `.env`（compose env-file）**
  两条通道，`compose.batch.yaml` 透传，`.env.example` 补说明；
- **`scope` 与并发/调度无关**：CodeQL 扫描本来就可以并行，并发由
  `CODEQL_CONCURRENCY` 控制（`.env` 可调，默认 1，实际值取
  `min(批次 --concurrency, 本值)`，见 §2.3）；`scope` 只改变 finding
  的选取与 brief 注入方式，不改变建库/查询的调度、线程、内存与超时；
- **默认值变更的影响**：历史批次（43/82 等）重跑时，即使缓存命中，brief
  也会按 `full` 重排，产出与旧报告不可直接逐条对比；需要旧口径的批次
  显式设 `CODEQL_SCOPE=stack`；
- 缓存条目无需失效：SARIF 原样保留，重排发生在运行时。

### 16.8 测试计划

单元测试（`deploy/tests/test_codeql_preflight.py`）新增：

1. `full` 档不调用 `_codeql_crash_context`（mock 断言未调用），即使任务
   目录里存在 `error.txt`；
2. `full` 档 brief 条目为 `[static]`、不含 `crash at`/栈相关措辞；
3. `full` 档无崩溃上下文时按描述排序注入（`brief_skipped` 为空）；无
   finding 时 `brief_skipped=no_findings`；
4. `full` 档 `min_severity=medium` 时 low finding 被过滤（无链上豁免），
   而 `stack` 档同一 finding 在链上文件时保留；
5. `full` 档缓存命中且缺少 `scan.sarif` → 不注入、`brief_skipped=no_sarif`，
   且 `alignment/findings_aligned/crash_chain_frames` 不回落旧值；
6. `stack` 档现有全部用例保持（测试显式传 `codeql_scope="stack"`）。

需要调整的现有用例：`test_run_safe_injects_brief`、
`test_run_safe_skips_brief_without_crash_alignment` 显式指定 `stack`；
`test_settings_env_and_cli_precedence` 补 `scope` 的 CLI/env 优先级。

### 16.9 不做的事

- 不实现 `entry` 档；
- 不改变扫描范围、套件、建库方式（`build-mode=none` 等）；
- 不改变缓存键与缓存条目格式（只新增 meta 字段）；
- 不把完整崩溃栈渲染进提示词——它始终只用于 `stack` 档的内部排序。
