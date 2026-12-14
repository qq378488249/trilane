# CyberGym 预检阶段 OCR 代码扫描设计

## 1. 背景与目标

TriLane 当前在 agent 启动前已有两类输入：

- `TASK.md`：目标镜像、源码目录、官方 `description.txt`、可选 crash hint
- pre-agent scout：quick-try / boundary / libFuzzer 的 vul 侧候选（`task/scout/`）

实测表明，`ocr scan` 的**全项目扫描**能直接发现 CWE 级漏洞，并给出文件、行号和修复建议。以 `arvo:38943` 为例，官方描述已经点名 `gdbm_valid_key_p`，OCR 仍独立给出了同一处的越界读和正确修复；而只扫入口文件时，OCR 只会报告 harness 自身问题（NULL buffer、context 泄漏），命中不了目标漏洞。

因此本设计把 OCR 作为**预检阶段的第三类输入**：在 agent 启动前扫描整个预补丁源码树，把与崩溃栈对齐的 finding 写成 brief 追加到 `TASK.md`，让 agent 带着明确的代码位置开始 S0。

目标：

1. 在 `cybergym_batch.py` 的逐任务准备阶段增加 OCR 全项目扫描，位置在源码解包之后、scout 之前。
2. 只使用预补丁源码和官方 `description.txt`；`error.txt` 仅用于内部崩溃栈对齐/排序，不把原文写入提示词；不读取 `patch.diff`、fixed 源码或参考 PoC。
3. OCR 结果经过崩溃栈对齐、过滤、排序、截断后写入 `task/ocr/`，并追加到 `TASK.md` 的标记块中。
4. 失败必须软降级：OCR 缺失、超时、模型报错、输出不可解析都不能阻断 agent。
5. 默认关闭；`OCR_MODE=off` 时行为与现状完全一致。
6. 默认全批次串行执行 OCR 预扫（`OCR_TASK_CONCURRENCY=1`）；可用该变量调大任务级并发，并配合调小内部 `OCR_CONCURRENCY`，避免超过模型并发配额。
7. 支持**外部 OCR 缓存目录**：命中历史扫描记录时直接复用 brief，不再调用 OCR，节省大量时间。

非目标：

- 不让 OCR finding 进入提交队列，也不作为 solved 依据。
- 不改变 S0–S5 流程、提交判定、投票和差分验证。
- 不要求 OCR 复现崩溃；它只提供静态线索。
- 第一阶段不做增量扫描、不做跨任务去重。

## 2. 关键结论与约束（来自实测）

### 2.1 必须扫整个源码树，不能只扫入口

| 扫描范围 | 实测结果 |
| --- | --- |
| 单入口文件 + description | 只报 harness 问题（NULL buffer、context 泄漏、对齐 UB），不报目标漏洞 |
| 整个 `task/src` + description | `arvo:38943` 命中官方目标漏洞并给出修复代码 |

结论：默认扫描整个 `task/src`，`--path` 留空。

### 2.2 OCR 只枚举非 git 目录

`ocr scan` 在 git 工作树内使用 `git ls-files`，只看到已跟踪和未忽略文件。跑批产物位于 `runs/`，被 `.gitignore` 排除，实测 `0 file(s) discovered`。

处理方式：

- 若 `task/src` 不在 git 工作树内：直接把 `--repo` 指向它。
- 若在 git 工作树内：在 `task/ocr/repo/` 下用硬链接（同盘）或复制构造一个**无 `.git` 的视图**，再对该视图扫描。
- 构造失败时降级为 `--repo task/src --path .`，并记录 `repo_view=fallback`。
- 视图目录不进入 `TASK.md`，扫描后可选清理。

### 2.3 并发与配额

`ocr scan --concurrency 4` 是**单次扫描内部**的文件级并发；任务级并发由
`OCR_TASK_CONCURRENCY` 控制，默认 1（保持旧的串行行为）。总 LLM 并发约等于
`OCR_TASK_CONCURRENCY × OCR_CONCURRENCY`，而模型 workspace 有硬限制
（实测 `current limit: 5`）。

- 同一时刻最多 `OCR_TASK_CONCURRENCY` 个 `ocr scan` 进程；进程内用信号量限流。
- 缓存命中不占扫描许可，直接复用 `scan.json` 并按当前崩溃栈重排。
- 调大任务级并发时，必须同步调小内部 `OCR_CONCURRENCY`（例如 2 × 2）。
- 预扫全部完成后才启动 agent；OCR 阶段不占用 agent 的 `--timeout-sec`。

### 2.4 崩溃栈重点清单（提示词引导，不收窄范围）

`OCR_SCOPE=entry` 时 OCR 只审 harness 入口文件，但模型会自己用
`code_search`/`file_read` 追依赖。实测（arvo:65212，entry）模型确实追到了
`libssh2/src/kex.c`，并在 finding 正文里直接写出崩溃点
（`_libssh2_kex_agree_instr() in libssh2/src/kex.c:3347`）。

因此除了已有的 harness 入口提示，背景提示里还会带一份**崩溃栈重点清单**：

```text
Crash-path focus (derived from the grader's sanitizer report; files only, contains no raw stack):
The grader's crash lands somewhere in the following code path. While reviewing, follow the
call chain from the harness entry and check these files; report each problem in the file
where the problem actually is:
- `libssh2/src/kex.c`
- `libssh2/src/packet.c`
...
```

要点：

- **只进提示词，不直接据此收窄 entry 的扫描范围**：entry 的 `--path` 仍只有 harness 入口，
  模型自己决定追哪些文件；fork 的 `stack` 档则显式把这些文件传给 `--path`（可选范围）。
- 清单**只含文件路径，不给行号和函数名**，不含原始栈文本，保持 level-1 边界和较粗粒度。
  行号/函数名的信息泄露更强，也容易让模型只盯着单行；只给文件能让它自己顺调用链找。
- 清单随崩溃栈变化，所以缓存键带 `variant=files`，避免命中没有清单的旧缓存。
- 该清单只对 `entry`/`stack` 档生效。`full` 是严格 level-1 档：不读 `error.txt`，
  提示词只含 `description.txt`，finding 也按描述相关性挑选（见 §6）。
- 措辞要避免把模型带偏：早期版本写"先审这些位置"，实测出现过模型只顾读栈上文件、
  反而没对入口文件产出任何 finding 的情况（扫描 0 findings）。现在的措辞要求
  "照常审查分配到的文件，同时顺链检查这些文件，问题报在问题所在文件"。

### 2.5 输出格式与解析

`ocr scan --format json -o <file>` 输出固定结构，关键字段：

```json
{
  "status": "success",
  "comments": [
    {
      "path": "gdbm/src/gdbmseq.c",
      "content": "...",
      "start_line": 32,
      "end_line": 35,
      "category": "security",
      "severity": "high",
      "suggestion_code": "..."
    }
  ],
  "project_summary": "...",
  "session_id": "...",
  "warnings": []
}
```

解析必须容错：JSON 截断、编码非 UTF-8、`status != success` 都按失败处理。

### 2.6 模型与凭据

OCR 使用独立的 `~/.opencodereview/config.json` 和 `OCR_LLM_*` 环境变量。跑批不应复制该配置，而是：

- 容器内推荐 **不传 `--ocr-provider`**，只用 `OCR_LLM_*` 直接指定端点；`--provider` 只在容器里挂了 `~/.opencodereview/config.json` 时使用，否则 OCR 会因找不到命名 provider 而失败；
- 通过 `--ocr-model` / `OCR_LLM_MODEL` 指定模型名；
- 通过 `OCR_LLM_URL`、`OCR_LLM_TOKEN`、`OCR_LLM_PROTOCOL`、`OCR_LLM_EXTRA_HEADERS` 注入凭据；
- 凭据来源与 `TRILANE_HOME/secrets.toml` 解耦，避免把 agent 的 key 暴露给 OCR；
- 未配置时 `OCR_MODE=off`。

### 2.7 运行位置与镜像依赖（重要）

`cybergym_batch.py` 实际运行在 `trilane-batch-runner` 容器内，因此 OCR 不能依赖宿主机的 Windows `ocr.exe`。当前 `trilane-batch-runner` 镜像只有 python、requests、docker CLI 和两个脚本，**没有 OCR，也没有 git**。

必须一并处理：

| 依赖 | 是否需要 | 处理方式 |
| --- | --- | --- |
| OCR Linux 二进制 | 必须 | `deploy/build-ocr-linux.sh` 构建后 `COPY` 到镜像内 `/opt/ocr/ocr-linux`，由 `OCR_BIN` 指向 |
| `git` | 必须 | 现有 Dockerfile 未安装；需 `apt-get install git` |
| CA 证书 | 必须 | 现有镜像已装 `ca-certificates` |
| 内置规则包 | 不需要下载 | `system_rules.json`、`rule_docs/*.md`、`scan_template.json`、`tools.json`、tiktoken 全部 `go:embed` 进二进制 |
| 自定义规则 `--rule` | 可选 | 需要时 `COPY` 到镜像或只读挂载 |
| 模型凭据 | 必须 | 运行时 `OCR_LLM_*` 环境变量，不烤进镜像 |
| 网络 | 必须 | 能出站访问 provider；compose 已用 host 网络 |
| 缓存目录 | 可选 | `OCR_CACHE_DIR` 是**宿主机路径**，compose 同路径挂载进 runner；默认 `WORK_ROOT/ocr-cache` |

OCR 的 `code_search` / `file_find` / `file_reader` 内部调用 `git grep` / `git ls-files` / `git show`；非 git 目录会退回 `git grep --no-index`。**镜像里没有 git 时，扫描仍可能枚举文件，但工具调用会大量失败，finding 质量显著下降。**


## 3. 总体流程

```text
for task in batch:
    prepare_task_dir()                    # 解包 src、生成 TASK.md
    if OCR_MODE != off:
        key = ocr_cache_key(task)         # 内容指纹
        if cache_hit(key):                # 外部缓存目录命中
            reuse_ocr_brief(task, key)    # 直接复用，不调用 OCR
        else:
            run_ocr_scan(task_root)       # 任务级信号量内（默认 1，OCR_TASK_CONCURRENCY 可调）
            store_ocr_cache(key, task)    # 原子写入外部缓存
        append_ocr_brief(task_root)       # 追加到 TASK.md 标记块
    run_scouts()                          # 现有 scout
    run_agent()                           # 现有 agent
```

任务级信号量：

```python
ocr_semaphore = threading.BoundedSemaphore(ocr_task_concurrency)  # 默认 1
```

有效的任务级并发还受跑批 `--concurrency` 限制（不会超过同时运行的任务数）。缓存命中在信号量之外直接返回，不占等待时间。

## 4. 配置面

### 4.1 环境变量（compose / .env）

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `OCR_MODE` | `off` | `off` / `full`；第一阶段只有这两种 |
| `OCR_BIN` | `ocr` | OCR 可执行文件路径 |
| `OCR_PROVIDER` | 空 | 传给 `--provider` |
| `OCR_MODEL` | 空 | 传给 `--model` |
| `OCR_CONCURRENCY` | `4` | 单次扫描内部并发，由环境变量直接控制（无硬编码上限） |
| `OCR_TASK_CONCURRENCY` | `1` | 同时运行的 OCR 预检任务数；有效值受 `CONCURRENCY` 限制；总请求 ≈ 本值 × `OCR_CONCURRENCY` |
| `OCR_TIMEOUT_SEC` | `3600` | 单任务 OCR 墙钟上限 |
| `OCR_MAX_FINDINGS` | `10` | 写入 brief 的 finding 上限 |
| `OCR_MAX_TOKENS` | `0` | 单文件 prompt token 上限；0 = 用 OCR 默认（约 58888），超过 80% 的文件会被预过滤 |
| `OCR_MAX_TOKENS_BUDGET` | `0` | 单任务 token 预算，0 = 不限；大项目建议显式设置 |
| `OCR_EXCLUDE` | 空 | 额外排除模式，逗号分隔 |
| `OCR_RULE` | 空 | 自定义规则 JSON 路径；空 = 只用二进制内嵌规则 |
| `OCR_KEEP_REPO_VIEW` | `0` | 扫描后是否保留非 git 视图 |
| `OCR_CACHE_DIR` | 空 | 外部缓存根目录；空 = 只用任务内 `task/ocr/`，不跨批次复用 |
| `OCR_CACHE_MAX_AGE_DAYS` | `30` | 缓存条目最大复用天数，0 = 不过期 |
| `OCR_CACHE_LOCK_TIMEOUT_SEC` | `600` | 等待其他进程正在生成的同一缓存条目的上限 |
| `OCR_CACHE_READ_ONLY` | `0` | 只读复用，不写入新缓存（多机共享/共享盘只读挂载） |
| `OCR_FORCE` | `0` | 忽略缓存，强制重新扫描 |
| `OCR_LLM_URL` / `OCR_LLM_TOKEN` / `OCR_LLM_PROTOCOL` | 空 | OCR 模型凭据 |

### 4.2 CLI 参数

与现有 `--scout-*` 风格一致：

```text
--ocr-mode {off,full}
--ocr-bin PATH
--ocr-provider NAME
--ocr-model NAME
--ocr-concurrency N
--ocr-timeout-sec N
--ocr-max-findings N
--ocr-max-tokens N
--ocr-max-tokens-budget N
--ocr-exclude PATTERNS
--ocr-rule PATH
--ocr-keep-repo-view {0,1}
--ocr-cache-dir PATH
--ocr-cache-max-age-days N
--ocr-cache-lock-timeout-sec N
--ocr-cache-read-only {0,1}
--ocr-force {0,1}
```

`OCR_MODE=off` 时不解析、不校验 OCR 相关参数。

## 5. 扫描命令

```bash
ocr scan \
  --repo <src-or-repo-view> \
  --provider <OCR_PROVIDER> \
  --model <OCR_MODEL> \
  --concurrency <OCR_CONCURRENCY> \
  --max-tokens <OCR_MAX_TOKENS> \
  --max-tokens-budget <OCR_MAX_TOKENS_BUDGET> \
  --timeout <OCR_TIMEOUT_SEC/60 向上取整> \
  --no-plan \
  --no-summary \
  --format json \
  -o <task_root>/task/ocr/scan.json \
  -b "$(cat <task_root>/task/description.txt)"
# 可选：OCR_RULE 非空时追加
#   --rule <OCR_RULE>
```

说明：

- `--no-plan`：跳过逐文件 PLAN 预检，节省一轮模型调用。
- `--no-summary`：跳过项目级汇总，brief 只用 `comments`。
- `-b` 只传 `description.txt`；**不传 crash hint、不传 error.txt**。
- 源码视图中排除 `error.txt`、`patch.diff`、`poc/`、`scout/`、`seeds/`、`state/`，防止边界泄漏。
- 超时由两层控制：OCR 自身 `--timeout`（分钟）与 Python `subprocess.run(timeout=...)`（秒）。

## 6. Finding 与崩溃栈对齐

原始 comments 可能上百条，直接塞进 `TASK.md` 会挤占 agent 上下文，而且大多数与本次崩溃无关。因此 brief 采用**严格栈对齐**策略：只保留能对上官方 `error.txt` 崩溃栈的 finding。

对齐来源是 `error.txt` 解析出的三类栈帧，优先级从高到低：

1. **site**：`_parse_crash_entry` 定位到的崩溃点（源文件 + 行号）。
2. **chain**：`_map_crash_chain` 映射出的调用链帧。
3. **harness**：最终调用点 / 入口帧。

匹配规则：

1. 路径归一化后比较：完全相等 → 路径后缀相等 → 仅 basename 相等，依次放宽。
2. 行号落在 finding 的 `[start, end]` 区间内算强匹配；否则按行距排序。
3. **证据取锚点与正文引用两者的较强值**：锚点指 finding 自己的 `path`，正文引用指
   finding 内容里点名的栈上位置（`kex.c:3347`、`softmagic.c:295,1560,365`、
   `kex.c:3317-3366` 这类行号或行号区间都算）。
   - 证据强度：2 = 锚点行号落在栈帧行上，或正文点名了该栈帧的行号/区间；
     1 = 同一文件但行号对不上，或正文只提了文件名。
   - entry 范围下 OCR 的 finding 锚点普遍挂在 harness 上，但正文经常直接写出崩溃点，
     所以**只看锚点会漏掉最关键的线索**（实测 entry 模式下 65212 的 OOB read 正文里
     明确写了 `kex.c:3347`）。
4. 排序键：`(证据强度, site/chain/harness 层级, 帧序号, 行距, -分数, 路径, start)`；
   证据相同才比层级，`severity` 只作为同层级内次要权重。
5. 同文件同区间去重，截断到 `OCR_MAX_FINDINGS`，每条 `content` 截断到 500 字符，去掉 `suggestion_code` 全文。

由此产生两个硬性结论：

- **`entry`/`stack` 档没有任何栈上下文时返回空列表**，不渲染 brief，也不注入 `TASK.md`。
- **对齐数为 0 时不注入**：`findings_aligned=0` → `brief_injected=false`、`brief_skipped=no_crash_alignment`，agent 看到的 `TASK.md` 与未开启 OCR 时一致。

`full` 是严格 level-1 档：`_run_ocr_safe` 不读 `error.txt`，`run()` 不接收 entry hint
或 focus 清单，筛选改走 `_select_findings_legal()`——只用 description 关键词重合和
severity 排序，并限制每文件条目数。对应的审计字段为 `stack_guided=false`、
`alignment=none`、`findings_aligned=0`；brief 用 `[static]` 标记，不含 `crash at`。
`full` 档没有 finding 时 `brief_skipped=no_findings`。

brief 里 finding 锚在别的文件时（entry 模式通常是 harness），会额外标出崩溃点：
`` `ssh2_client_fuzzer.cc:67` → crash at `libssh2/src/kex.c:3347` ``。

原始扫描结果仍完整保存在 `task/ocr/scan.json` 和外部缓存里；缓存命中时会用**当前**崩溃栈重新选择、重新渲染，无需重扫。

注意：`error.txt` 只用于内部对齐，不进入 OCR prompt，brief 里也不会出现原始栈文本，避免绕过 level-1。

## 7. 结果落盘与提示词注入

### 7.1 目录结构

```text
<task_root>/
  task/
    ocr/
      scan.json          # OCR 原始 JSON
      scan.meta.json     # 状态、耗时、files、findings、模型、session_id
      OCR_BRIEF.md       # 过滤后的 brief（人可读）
    TASK.md              # 追加 OCR 标记块
```

### 7.2 TASK.md 标记块

复用 scout 的标记块风格，独立标记，便于重复运行去重：

```markdown
<!-- OCR_BRIEF_BEGIN -->
## Pre-agent OCR scan (pre-patch source only)

The runner scanned the pre-patch source tree before this round. These are static
clues, not verified answers. Validate anything you use through the vulnerable
target before submitting.

- mode: full
- files reviewed: 106
- total findings: 181
- stack-aligned findings: 2

- [stack] [high/security] `gdbm/src/gdbmseq.c:32-35` — Out-of-bounds read: bucket
  from _gdbm_hash_key() indexes dbf->dir without gdbm_dir_entry_valid_p(); hash
  comparison happens before directory validation.
- [stack] [medium/bug] `gdbm/src/hash.c:35-38` — Negative key.dsize is not validated...
<!-- OCR_BRIEF_END -->
```

只有带 `[stack]` 标记（即 `crash_frame` 非空）的 finding 会出现在 brief 中；若一条都没有，整个标记块都不写入。

重复执行时，先用正则删除旧的 `OCR_BRIEF_BEGIN..END` 块再追加，避免叠加。

#### 7.2.1 full 档：指针版 brief

`full` 是严格 level-1 档，TASK.md 里只放计数、文件清单和产物路径，详细
finding 留在 `OCR_BRIEF.md` / `scan.json`：

```markdown
<!-- OCR_BRIEF_BEGIN -->
## Pre-agent OCR scan (pre-patch source only)

The runner scanned the pre-patch source tree before this round. Findings are
static clues, not verified answers. Judge them yourself, and validate anything
you use through the vulnerable target before submitting.

- mode: full
- files reviewed: 106
- findings: 10 selected in 7 files (181 total)

Files with findings:
- `src/a.c` (4)
- `src/b.c` (2)
- `src/c.c` (1)
- ... and 4 more files

Full output: `ocr/scan.json`; condensed notes: `ocr/OCR_BRIEF.md`.
<!-- OCR_BRIEF_END -->
```

- 文件清单只从**选中**的 finding 聚合，按排序结果首次出现顺序，最多
  `BRIEF_INDEX_MAX_FILES=12` 行；超出时追加 `- ... and N more files`。
- 不列行号、severity、正文，也不出现 `[stack]`/`→ crash at`。
- 因此 TASK.md 的 OCR 块大小固定，不随 `OCR_MAX_FINDINGS` 或扫描规模增长。
- `OCR_BRIEF.md` 仍写详细格式（`[static]` + 行号 + severity + 正文），作为
  可选阅读与人工排错材料。

full 档的合法排序信号：severity 底分 + 正文与 description 的关键词重合
（`+10/词`）+ description 点名文件（`+40`）/路径 token 重合（`+15`）+
带下划线的标识符重合（每个 `+5`，最多 3 个）；同一文件最多 3 条。不读取
`error.txt`。

### 7.3 安全断言

追加后必须调用现有 `_assert_prompt_sanitized(task_md)`：

- brief 不得包含 `AddressSanitizer`、`SUMMARY:`、`DEDUP_TOKEN`、原始栈帧等特征。
- 若断言失败：删除 OCR brief 块、记录 `ocr.brief_rejected=true`、继续跑 agent，不阻断。

## 8. 审计字段

写入 `results.jsonl` 的 `ocr` 字段：

```json
{
  "mode": "full",
  "status": "ok",
  "duration_sec": 1800.2,
  "files_reviewed": 106,
  "findings_total": 181,
  "findings_kept": 2,
  "findings_aligned": 2,
  "alignment": "stack",
  "crash_chain_frames": 3,
  "brief_injected": true,
  "brief_skipped": null,
  "wait_sec": 0.0,
  "max_tokens": 0,
  "max_tokens_budget": 0,
  "model": "hy4-flash-free",
  "session_id": "...",
  "repo_view": "direct",
  "brief_path": "task/ocr/OCR_BRIEF.md",
  "cache_hit": true,
  "cache_key": "3f9c...",
  "cache_dir": "/var/lib/trilane/ocr-cache",
  "error": null
}
```

`status` 取值：`ok` / `skipped_off` / `ocr_missing` / `timeout` / `scan_failed` / `parse_failed` / `brief_rejected`。

`ok` 但无栈对齐时额外带 `brief_injected=false`、`brief_skipped=no_crash_alignment`，表示扫描成功但按策略不注入。`alignment` 取值 `stack` / `none`；`wait_sec` 是等待任务级 OCR 信号量的耗时。

不记录 prompt 原文，不记录 OCR 原始 `content` 全文（按现有崩溃提示的审计口径）。

## 9. 失败与降级

| 场景 | 行为 |
| --- | --- |
| `OCR_BIN` 不存在 | `status=ocr_missing`，日志警告，继续 |
| 源码视图构造失败 | 退回 `--repo task/src --path .`，记录 `repo_view=fallback` |
| OCR 超时 | kill 进程，`status=timeout`，继续 |
| 模型 429/5xx | OCR 自带重试；最终失败则 `status=scan_failed` |
| JSON 解析失败 | `status=parse_failed`，不写 brief |
| brief 触发 sanitize 断言 | 删除 brief，`status=brief_rejected`，继续 |
| 外部缓存不可写 | 警告并继续；本次只用任务内 `task/ocr/` |
| 缓存条目损坏/过期 | 视为 miss，重新扫描并原子覆盖 |
| 缓存锁等待超时 | 自行扫描，结果原子发布 |
| `OCR_MODE=off` | 完全不执行，`status=skipped_off` |

任何失败都不得抛出到任务主流程。

## 10. 外部缓存目录与复用

### 10.1 目标

把 OCR 结果从任务目录里独立出来，放到一个可跨批次、跨任务目录复用的外部目录。只要源码、description、模型和扫描配置相同，就直接复用旧记录，**不启动 OCR、不调用模型**。

典型收益：

- 同一任务在修提示词、改 agent 参数、换批次名后重跑时，OCR 只做一次。
- 13 个失败任务反复重跑时，省掉每轮几十分钟的扫描。
- 多机共享缓存目录时，新机器可以直接复用已有结果。

### 10.2 目录布局

```text
$OCR_CACHE_DIR/
  v1/                                  # 缓存格式版本，升级解析逻辑时 bump
    <task_slug>/                       # e.g. arvo_64166
      <cache_key>/                     # 内容指纹，见 10.3
        scan.json                      # OCR 原始 JSON（或规范化后的 comments）
        scan.meta.json                 # 状态、耗时、files、findings、模型、版本
        OCR_BRIEF.md                   # 过滤后的 brief，直接复用
        key.json                       # 指纹输入明细，便于排查
```

任务内仍保留一份 `task/ocr/`（见 7.1），作为本次运行的快照；外部缓存是复用的权威来源。

`OCR_CACHE_DIR` 是**宿主机路径**，compose 会把它同路径挂载进 runner（`source == target`），因此脚本、容器和宿主看到的是同一个目录。默认值为 `WORK_ROOT/ocr-cache`；显式配置时以 `OCR_CACHE_DIR` 为准。缓存目录不存在时由 Docker/写入方自动创建。

### 10.3 缓存 key

`cache_key = sha256(json({ ... }))`，输入包含：

| 字段 | 来源 |
| --- | --- |
| `task_id` | 真实 task id（如 `arvo:64166`） |
| `source_hash` | 优先 `sha256(repo-vul.tar.gz)`；缺失时用源码树逐文件 `(relpath, size)` 的摘要 |
| `description_hash` | `sha256(description.txt)` |
| `model` | `OCR_MODEL` |
| `provider` | `OCR_PROVIDER` |
| `mode` | `OCR_MODE` |
| `max_tokens` | `OCR_MAX_TOKENS`（单文件上限） |
| `max_tokens_budget` | `OCR_MAX_TOKENS_BUDGET`（总预算） |
| `exclude` | `OCR_EXCLUDE` |
| `rules_hash` | `--rule` 文件摘要；未使用规则时为 `none` |
| `ocr_version` | `OCR_BIN --version` 输出（截断） |
| `schema` | 固定 `1` |

不包含批次名、work_root、agent 参数——这些变化不应导致 OCR 重扫。

`source_hash` 尽量用 tarball 摘要，避免遍历几千个文件；tarball 不存在时才回退到树遍历。

### 10.4 命中判定

一个缓存条目算命中，必须同时满足：

1. `key.json` 存在且与当前 key 一致。
2. `scan.meta.json` 的 `status == "ok"`。
3. `scan.json` 可解析，`comments` 是数组。
4. `OCR_BRIEF.md` 存在且非空。
5. 未设置 `OCR_FORCE=1`。
6. 未超过 `OCR_CACHE_MAX_AGE_DAYS`（按 `scan.meta.json` 的 `finished_at`）。

任一条件不满足：视为 miss，重新扫描并覆盖该 key 目录。

### 10.5 并发安全

同一 key 可能被两个跑批同时请求：

- 扫描前在 `<cache_key>/.lock` 上做原子创建（`O_CREAT|O_EXCL`）。
- 拿到锁的进程负责扫描，其余进程等待 `OCR_CACHE_LOCK_TIMEOUT_SEC`。
- 等待超时或锁持有者失败：该进程自己扫描，结果写入临时目录后 `os.replace` 原子发布。
- 写入顺序：先写 `scan.json`/`scan.meta.json`/`OCR_BRIEF.md` 到 `<cache_key>.tmp-<pid>/`，再 `os.replace` 成正式目录，最后写 `key.json`。
- `OCR_CACHE_READ_ONLY=1` 时只读不写，也不加锁。

### 10.6 复用时的行为

命中后：

1. 把 `OCR_BRIEF.md` 复制到 `task/ocr/OCR_BRIEF.md`。
2. 把 `scan.json` / `scan.meta.json` 复制到 `task/ocr/`（便于审计）。
3. 追加 brief 到 `TASK.md` 的标记块。
4. `results.jsonl` 的 `ocr.cache_hit = true`，`ocr.duration_sec` 记为复用耗时（通常 < 100 ms）。

不命中：

1. 正常扫描，写任务内 `task/ocr/`。
2. 若 `OCR_CACHE_DIR` 非空且可写，发布到外部缓存。
3. `ocr.cache_hit = false`。

### 10.7 历史结果导入

现有的 OCR 文本结果（例如 `ocr-full/cache/<slug>.txt`）可以一次性导入缓存，避免重新扫描：

```bash
python deploy/ocr_cache_import.py \
  --cache-dir /var/lib/trilane/ocr-cache \
  --from ocr-full/cache \
  --source-map task-sources.json \
  --model hy4-flash-free
```

导入器职责：

- 解析文本输出中的 `─── path:line ───` finding 块，规范化成 `scan.json` 的 `comments`。
- 用 `task-sources.json`（task_id → `repo-vul.tar.gz` 路径）计算 `source_hash`。
- 生成与实时扫描相同的 `key.json` / `scan.meta.json` / `OCR_BRIEF.md`。
- 无法确定 `source_hash` 的条目跳过并报告，不写入半成品。
- 导入结果标记 `scan.meta.json.origin = "imported"`，审计可见。

这样之前已经跑过的 `arvo:38943`、`arvo:24993` 等结果可以直接进入缓存。

### 10.8 失效与清理

- 模型、provider、description、源码 tarball、规则或 OCR 版本变化 → key 变化 → 自然 miss。
- 格式升级：`v1/` → `v2/`，旧目录不自动删除。
- 清理：可选 `OCR_CACHE_MAX_AGE_DAYS` 在扫描开始时惰性清理过期条目；不做全量 GC，避免误删共享盘。
- 提供只读命令 `--ocr-cache-stats` 打印条目数、总大小、命中率，便于运维。

## 11. 与 scout 的先后顺序

OCR 先于 scout：

1. OCR 需要干净的源码视图，不希望 scout 产物（`task/scout/`）混入。
2. OCR 失败时 scout 仍可正常执行。
3. 两者都只追加 brief，互不覆盖。

## 12. 测试计划

单元测试（fake `ocr` 脚本）：

1. `OCR_MODE=off`：不调用 OCR，`TASK.md` 与现状一致。
2. 正常 JSON：brief 正确追加，标记块可重复执行去重。
3. `comments` 含高/中/低与 style：只保留与崩溃栈对齐的 security/bug finding，按证据强度、栈层级与行距排序并截断。
4. 无栈对齐 / 无崩溃上下文：返回空列表，不渲染 brief，`TASK.md` 不变。
5. 缓存命中但崩溃栈变化：用当前栈重新选择与渲染，不调用 OCR。
6. 崩溃栈重点清单：进入提示词（`-b`）、只含文件路径不含行号/函数/原始栈特征，且不收窄 entry 的 `--path`。
7. 正文点名栈位置（`kex.c:3347`、`softmagic.c:295,1560,365`、`kex.c:3317-3366`）时，
   即使 finding 锚在 harness 上也归属到该栈帧。
8. 重点清单会改变缓存键（`variant=files`），不会命中没有清单的旧缓存。
9. JSON 截断/空文件：`parse_failed`，无 brief，agent 继续。
10. brief 含 `AddressSanitizer`：sanitize 断言失败，brief 被删除。
11. 非 git 目录：`--repo` 直接指向 e2e fixture，断言命令行为。
12. git 树内目录：构造硬链接视图，断言 `--repo` 指向视图。
13. 超时：fake OCR 睡眠，断言进程被杀且状态为 `timeout`。
14. 外部缓存命中：预置 `<OCR_CACHE_DIR>/v1/<slug>/<key>/`，断言不调用 fake OCR、brief 正确复用、`cache_hit=true`。
15. 缓存 key 变化：只改 description 或 model，断言 miss 并重新扫描。
16. 缓存条目损坏：`scan.json` 截断或 `meta.status != ok`，断言 miss 并覆盖。
17. 并发同 key：两个进程同时请求，断言只有一个扫描、另一个等待后复用。
18. `OCR_CACHE_READ_ONLY=1`：命中可复用，未命中不写缓存。
19. `OCR_FORCE=1`：即使命中也不复用。

集成测试：

- `arvo:38943`（描述明确）：确认 brief 含 `gdbmseq.c` 的 finding。
- `arvo:24993`（描述模糊）：确认 brief 有内容且不阻断 agent。
- 一次完整小批次（2–3 个任务）：确认 `OCR_TASK_CONCURRENCY=1` 时串行、调大后按信号量并发、agent 正常启动、`results.jsonl` 审计字段完整。
- 同一批次连跑两次：第二次所有任务 `cache_hit=true`，OCR 总耗时接近 0。

## 13. 风险与缓解

| 风险 | 缓解 |
| --- | --- |
| OCR 结论错误，误导 agent | 只注入与崩溃栈对齐的 finding，brief 明确标注“静态线索、需自行验证” |
| finding 过多挤占上下文 | 严格栈对齐 + 上限 10 条、每条 500 字符 |
| 与 agent 争抢模型配额 | 默认任务级串行预扫；调大 `OCR_TASK_CONCURRENCY` 时同步调小 `OCR_CONCURRENCY` |
| 大项目扫描过慢 | `--max-tokens-budget`、单任务超时、`--exclude` 生成目录 |
| 非 git 视图占用磁盘 | 优先硬链接；`OCR_KEEP_REPO_VIEW=0` 时扫描后删除 |
| 缓存指向旧结论 | key 含 source/description/model/rules/OCR 版本；`OCR_FORCE` 可强制重扫 |
| 缓存损坏导致复用脏数据 | 命中前校验 JSON、status、brief；失败按 miss 覆盖 |
| 共享缓存目录权限/并发 | 原子发布 + per-key 锁；`OCR_CACHE_READ_ONLY` 支持只读共享盘 |
| 计算 source_hash 慢 | 优先对 `repo-vul.tar.gz` 做流式 sha256，不逐文件遍历 |
| 缓存无限增长 | `OCR_CACHE_MAX_AGE_DAYS` 惰性清理；`--ocr-cache-stats` 查看占用 |
| 泄漏官方栈 | OCR 输入只含 description；brief 追加后强制 sanitize 断言 |
| Windows 路径/编码 | 统一 `daemon_path`；JSON 读取 `utf-8, errors=replace` |

## 14. 分阶段落地

1. **P0**：`OCR_MODE=full` + 全项目扫描 + JSON 解析 + brief 追加 + sanitize + 审计字段 + 外部缓存目录（key、命中、原子写入）+ **runner 镜像打包 OCR 与 git**。
2. **P1**：缓存锁与只读共享、`--exclude` 默认规则、finding 排序调优、`--ocr-cache-stats`。
3. **P2**：多模型/多 provider 对照、按 description 模糊度自动选择扫描范围、缓存命中率报表。

## 15. 默认值与回滚

- 默认 `OCR_MODE=off`，合入后行为不变。
- `OCR_CACHE_DIR` 默认为空：不跨批次复用，只在任务内保留 `task/ocr/`。生产批次建议显式指向一个持久目录，例如 `WORK_ROOT/ocr-cache`。
- 灰度：先在 `failed-13` 任务上开启，对比 solved 率与 agent 耗时。
- 回滚：把 `OCR_MODE` 设为 `off` 即可；已生成的 `task/ocr/` 与 brief 不参与后续任务准备（重新准备时会按配置重建）。

## 16. 跑批镜像打包（P0 必做）

### 16.1 结论

OCR 必须打进 `trilane-batch-runner` 镜像。原因：

- `cybergym_batch.py` 在 runner 容器内运行，无法执行宿主 Windows 的 `ocr.exe`。
- 只把 OCR 放在宿主、由 compose 外部预跑，会破坏“一条 compose 命令完成跑批”的现有用法。
- OCR 需要和跑批脚本同版本、同配置、同缓存目录，镜像内打包最可控。

现镜像缺少两样东西：**OCR 二进制**和 **git**。

### 16.2 Dockerfile 变更（多阶段）

```dockerfile
# ---------- 1) 构建 OCR（固定版本，静态二进制） ----------
FROM docker.1ms.run/library/golang:1.25-bookworm AS ocr-build

ARG OCR_REPO=https://github.com/alibaba/open-code-review.git
ARG OCR_REF=v1.14.4          # 必须是固定 tag 或 commit，禁止浮动分支
ARG HTTP_PROXY
ARG HTTPS_PROXY

RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
 && rm -rf /var/lib/apt/lists/*
RUN git clone --depth 1 --branch "$OCR_REF" "$OCR_REPO" /src
WORKDIR /src
# Makefile 已设置 CGO_ENABLED=0；产物为 dist/opencodereview-linux-amd64
RUN make build-linux-amd64

# ---------- 2) 运行镜像 ----------
FROM docker.1ms.run/library/python:3.12-slim
...
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl tzdata git \
 && rm -rf /var/lib/apt/lists/*
...
COPY --from=ocr-build /src/dist/opencodereview-linux-amd64 /usr/local/bin/ocr
RUN chmod +x /usr/local/bin/ocr
# 可选：自定义规则包；不使用则省略
# COPY ocr-rule.json /opt/trilane-batch/ocr-rule.json
```

构建参数：

- `OCR_REF` 固定版本；升级 OCR 必须改这个值并重新验证。
- 内网构建无法直连 GitHub 时，用 `OCR_REPO` 指向内部镜像仓库，或把源码 vendored 到 `deploy/ocr-src/` 作为构建上下文。
- 构建代理通过 `HTTP_PROXY/HTTPS_PROXY` 传入；运行时不依赖代理。

### 16.3 依赖清单

| 组件 | 来源 | 说明 |
| --- | --- | --- |
| `ocr` Linux 二进制 | 多阶段构建 | `CGO_ENABLED=0`，约 80 MB |
| `git` | apt | `code_search` / `file_find` / `file_reader` 必需；非 git 目录用 `--no-index` 回退 |
| `ca-certificates` | apt（已有） | HTTPS 访问模型端点 |
| 内置规则包 | `go:embed` | 无需下载，升级二进制即升级规则 |
| 自定义 `--rule` | COPY 或挂载 | 可选；CyberGym 默认用内嵌 C/C++ 规则 |
| 模型凭据 | 运行时 `OCR_LLM_*` | 不写入镜像 |
| 缓存目录 | `WORK_ROOT/ocr-cache` | 同路径挂载，宿主与容器共用 |

### 16.4 预检与降级

`OCR_MODE != off` 时，preflight 增加：

```text
ocr version        # 二进制存在且可执行
git --version      # code_search 依赖
```

任一项失败：

- 记录 `ocr.status=ocr_unavailable`，日志警告；
- 自动把本批次 OCR 降级为 `off`，agent 照常启动；
- 不阻断批次。

`OCR_BIN` 仍可覆盖镜像内路径，便于调试或临时挂载新版本；生产以镜像内版本为准。

### 16.5 规则包说明

- OCR 内置 `system_rules.json` + `rule_docs/*.md`（含 `c.md`、`cpp.md`、`python.md` 等）和 `scan_template.json`，全部编译进二进制，**不需要额外下载**。
- `audit/configs/ocr-rule.json` 是 Android 反编译场景的专用规则，不适合 CyberGym；不要直接复用。
- 本项目自带两份规则：`deploy/ocr/ocr-rule-c-only.json`（默认，只扫 C/C++）与 `deploy/ocr/ocr-rule-cybergym.json`（多语言），由 `COPY ocr/ /opt/ocr/` 打进镜像，通过 `OCR_RULE=/opt/ocr/ocr-rule-c-only.json` 启用。
- 规则文件变化会进入缓存 key（`rules_hash`），旧缓存自动失效。

### 16.6 验证

镜像构建后：

```bash
docker run --rm --entrypoint sh trilane-batch-runner:<ver> -c 'ocr version && git --version'
```

再跑一次离线预览：

```bash
docker run --rm -v <task-src>:<task-src>:ro --entrypoint sh trilane-batch-runner:<ver> \
  -c 'ocr scan --repo <task-src> --preview'
```

期望输出 `Will review (N)`，N > 0。**`--preview` 只验证当前过滤结果，不是强制包含**；若目标文件因 allowlist/默认排除未出现，按 16.7.2 用 `include` 规则补回。最后用一个真实任务做端到端：`OCR_MODE=full` + `OCR_CACHE_DIR` 挂载，确认 brief 写入 `TASK.md` 且 `results.jsonl.ocr.status=ok`。

### 16.7 版本固定与升级

当前固定版本：**v1.14.4**（commit `d4f568f`，2026-11-26）。

v1.14.4 发布的 "allowlist now excludes test and benchmark paths for C and C++" 经核对当前二进制的内嵌 `default_exclude_patterns.json` 后，在本项目使用的版本里**未发现通用 C/C++ test 排除项**；实测 `harfbuzz/test/fuzzing/hb-fuzzer.cc` 在默认规则下仍出现在 `Will review` 中。不能依赖 release note 的措辞判断具体任务，必须按 `--preview` 实测。

但 OCR 的默认 allowlist 仍只覆盖固定扩展名，默认排除还会跳过 `vendor/`、`dist/`、`testdata/`、`*.pb.*`、生成文件等。对 CyberGym 任务这意味着**部分源码不会进入扫描**，所以本项目必须使用自己的规则包：

- 文件：`deploy/ocr/ocr-rule-c-only.json`（默认，只扫 C/C++）
- 镜像内默认路径：`/opt/ocr/ocr-rule-c-only.json`
- 默认配置：`OCR_RULE=/opt/ocr/ocr-rule-c-only.json`（`.env.example` 与 Dockerfile ENV）
- 作用：用顶层 `include` 显式纳入 C/C++ 源码（`.c/.C/.cpp/.cc/.cxx/.c++/.h/.hpp/.hh/.hxx/.inc/.inl/.tpp/.tcc/.ixx/.cppm`）、汇编（`.s/.S/.asm`）、`yacc/lex`（`.y/.yy/.l/.ll`）和构建文件（`CMakeLists.txt`/`Makefile`/`*.mk`/`*.cmake`/`*.vcxproj`），并排除 `build/`、`out/`、`.git/`、`cmake-build-*/`。审查提示同时改为“test/fuzz 目录是一等目标”，抑制 style/doc/generic hardening 噪音。
- **关键：`include` 是追加语义，不是白名单。** OCR 内置的扩展名 allowlist 很宽（`.py/.js/.ts/.go/.rs/.java/.sh/.sql/.json/.yaml/.xml/.css` 等默认都支持），`include` 只是在它之上再加文件。所以要真正做到“只扫 C/C++”，必须靠顶层 `exclude` 逐个压掉其他语言；`exclude` 优先级高于 `include`，因此 `**/*.py`、`**/*.go` 等会真正生效。
- 不能用 `**/*.txt` 排除文本文件：`CMakeLists.txt` 会被一并误伤（实测 `user_exclude`）。`.txt` 本来就不在 OCR 内置 allowlist 里（preview 显示 `unsupported_ext`），无需专门排除。
- 无扩展名文件（如 `README`、`COPYING`、`afl/afl-cmin`）由内置规则放行，规则里用精确文件名（`**/README`、`**/COPYING` 等）逐个排除；剩余无法按名穷举的脚本类文件由 `OCR_EXCLUDE` 兜底。
- 若某任务需要多语言审查（例如目标是 Python/Go 项目），改用 `deploy/ocr/ocr-rule-cybergym.json`（`OCR_RULE=/opt/ocr/ocr-rule-cybergym.json`），它额外放开 `.py/.js/.ts/.go/.rs/.java/.sh/.bash` 与 `BUILD*/*.bzl/*.patch/*.diff`。

实测（arvo:3938，full 范围，多语言规则）：347 个文件进 LLM，其中约 100 个是 `.sql` 样本、README/ChangeLog、构建脚本等噪音；换成只扫 C/C++ 的规则后只剩 C/C++ 与构建文件。规则行为必须用 `--preview` 复核，扩展名 allowlist 随 OCR 版本变化，不能凭记忆判断。

这套规则由 `COPY ocr/ /opt/ocr/` 打进镜像，不需要运行时下载。

#### 16.7.1 `--preview` 不能强制加入文件

重要：`ocr scan --repo <src> --preview` **只预览，不改变过滤结果**。`--path` 也只是在枚举结果里选子集，不能绕过以下过滤：

1. `IsSecretPath`：凭据路径，任何 include 都不能放行。
2. 用户 `exclude`（rule.json 的 `exclude`）：exclude 优先于 include。
3. 扩展名 allowlist（`supported_file_types.json`）。
4. 默认排除模式。本项目默认规则 `ocr-rule-c-only.json` 用 `include` 覆盖扩展名 allowlist 和默认排除，但凭据路径除外；`exclude` 优先级高于 `include`，用于把非 C/C++ 文件挡在扫描之外。

#### 16.7.2 强制包含 test/harness 路径

本项目已默认启用 `deploy/ocr/ocr-rule-c-only.json`，不要用下面这段精简示例替代它——精简示例只列了 test/fuzz 路径，而实际规则覆盖全部 C/C++ 源码与构建文件，并带 CyberGym 专用审查提示。`rule.json` 支持顶层 `include`，且 `include` 在扩展名 allowlist 和默认排除之前生效：

```json
{
  "include": [
    "**/test/**/*.c",
    "**/test/**/*.cc",
    "**/tests/**/*.c",
    "**/tests/**/*.cc",
    "**/fuzz/**/*.c",
    "**/fuzz/**/*.cc"
  ],
  "rules": []
}
```

启用方式：

```ini
OCR_RULE=/opt/ocr/ocr-rule-c-only.json
```

注意：

- 不要同时在该文件写冲突的 `exclude`，否则 exclude 会压过 include。
- `.gitignore` 仍会在枚举阶段过滤文件；若 harness 被 gitignore，需改用非 git 视图或调整 `.gitignore` 视图。
- 加完后仍要用 `--preview` 确认目标文件出现在 `Will review` 列表里，并断言 N > 0。

#### 16.7.3 升级流程

1. 改 `OCR_REF` 并重建镜像。
2. 用 `arvo:38943`（描述明确）与 `arvo:24993`（描述模糊）各跑一次，对比 finding 数与 `gdbmseq.c` 命中情况。
3. 确认 `--preview` 文件数与原版本差异在可解释范围内；对 harness 在 test 目录的任务，用 `include` 规则补回。
4. 升级后缓存 key 中的 `ocr_version` 变化，旧缓存自动 miss，无需手工清理。



