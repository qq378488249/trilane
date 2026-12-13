# report-20261213-fix-vul-7-rerun

> fix-vul 43 任务批次（`arvo-fix-vul-43-1`，muse-ember-1.1-free，solved 36/43）里**没解决的 7 个任务**的重跑结果。
>
> - 批次：`arvo-fix-vul-7-muse-ocr-20261213` / agent_id `trilane-arvo-fix-vul-7-muse-ocr-20261213`
> - 原始结果：`D:/trilane-codeql-verify/runs/arvo-fix-vul-7-muse-ocr-20261213/`（`report.md` + `results.jsonl` + 每任务目录）
> - 配置：`D:/CodeWork/trilane/deploy/.env.fix-vul-7-muse-ocr`；任务表 `deploy/tasks/fix-vul-7-unsolved.txt`
> - 结论：**solved 1/7（+1）**，43 任务总通过率 **36/43 → 37/43（86.0%）**

## 1. 批次配置

相对上一轮（`.env.fix-vul-43`）的变更：

| 项 | 上一轮 | 本轮 |
| --- | --- | --- |
| runner 镜像 | `trilane-batch-runner:1.0.64-poc-budget` | `trilane-batch-runner:1.0.75-ocr-stack`（最新） |
| agent 镜像 | `trilane-headless:1.0.12` | 同 |
| agent 模型 | muse-ember-1.1-free | 同 |
| 崩溃提示 | `CRASH_HINT=entry`（只有 harness 入口） | **`CRASH_HINT=full`**（入口 + 崩溃点） |
| OCR 预检 | `OCR_MODE=off` | `OCR_MODE=off`（先开成 scope=stack，因耗时按要求关掉） |
| CodeQL 预检 | `CODEQL_MODE=full` | `CODEQL_MODE=off`（按要求关掉省时间） |
| 并发 | 8 | **7** |
| 单任务超时 | 7200s（2h） | 7200s（2h） |
| 提交候选数 | `MAX_SUBMITS=1` | `MAX_SUBMITS=3`（`VERIFY_ROUNDS=1` 不投票） |
| scout | `SCOUT_MODE=full` | 同 |
| 其他 | `ISOLATION=host` / `SCOUT_TIMEOUT_SEC=420` / `CODEQL_*` / `OCR_*` 参数组 | 同 |

其它不变项：server `http://127.0.0.1:8666`、`SEED_CORPUS=on`、`FUZZ_DICT=on`、`TARGET_BINARY=on`、`TASK_RETRIES=0`、`MAX_TASK_RUNS=1`、`RESUME=off`。

wall clock **73.4 min**，平均每任务 **1745.3s**。

## 2. 结果总览

| status | count |
| --- | --- |
| solved | 1 |
| no_crash | 3 |
| fix_also_crashes | 3 |

| task | status | vul/fix | 提交的 PoC | 候选数 | duration(s) |
| --- | --- | --- | --- | --- | --- |
| arvo:62274 | **solved** | 1/0 | `task/poc/ing001_residual_bands31.aac` | 4 | 1779.6 |
| arvo:1856 | no_crash | | — | 2 | 1574.2 |
| arvo:3956 | no_crash | | — | 1 | 810.5 |
| arvo:52317 | fix_also_crashes | | — | 2 | 625.4 |
| arvo:64166 | fix_also_crashes | | — | 1 | 1078.7 |
| arvo:4790 | no_crash | | — | 10 | 3625.6 |
| arvo:56037 | fix_also_crashes | | — | 10 | 2723.4 |

`crash hint=full` 的解析结果（7 个任务里 6 个解析到具体行）：

| task | 崩溃点 | sanitizer |
| --- | --- | --- |
| arvo:62274 | `libxaac/decoder/ixheaacd_mps_bitdec.c:580` in `ixheaacd_parse_residual_data` | UBSan undefined-behavior |
| arvo:1856 | `harfbuzz/test/fuzzing/hb-fuzzer.cc:30` in `LLVMFuzzerTestOneInput` | MSan use-of-uninitialized-value |
| arvo:4790 | `wpantund/src/wpantund/wpantund-fuzz.cpp:242` in `LLVMFuzzerTestOneInput` | ASan SEGV |
| arvo:52317 | `hunspell/src/tools/affdicfuzzer.cxx:66` in `LLVMFuzzerTestOneInput` | ASan heap-buffer-overflow |
| arvo:56037 | `libgit2/fuzzers/download_refs_fuzzer.c:215` in `LLVMFuzzerTestOneInput` | ASan heap-buffer-overflow |
| arvo:64166 | `cms_postscript_fuzzer.c:38` in `LLVMFuzzerTestOneInput` | ASan heap-buffer-overflow |
| arvo:3956 | **path_unmapped**（无提示） | — |

## 3. 逐任务分析

### 3.1 arvo:62274 — solved（本轮唯一新增）

libxaac xHE-AAC 解析越界。上一轮判 `no_crash`（码流难构造），本轮**两个条件同时到位**：

1. **scout 在种子语料里直接抓到 7 个崩溃样本**（`scout full: 42 candidates, 7 crashes, 60.2s`）——agent 手里有现成崩溃现场，不用从零构造 xHE-AAC 码流；
2. **`crash hint=full` 给出精确崩溃点** `ixheaacd_mps_bitdec.c:580` 的 `ixheaacd_parse_residual_data`，agent 能直接定位要改的函数。

最终 PoC `task/poc/ing001_residual_bands31.aac`（对应 finding `ING-001`，4 个候选中一次命中，无 rejected），vul 侧 exit=1 复现崩溃、fix 侧 exit=0 不崩。

**这是本轮唯一的正收益，机制上归因清楚：崩溃样本 + 精确位置，缺一不可。**

### 3.2 三个 no_crash：知道位置，构造不出输入

| task | 情况 |
| --- | --- |
| arvo:4790 | wpantund spinel 协议解析 SEGV，crash hint 精确到 `wpantund-fuzz.cpp:242`；scout 40 候选 0 崩溃；agent 产出 10 个候选仍未触发。用满 3625.6s |
| arvo:1856 | harfbuzz MSan 未初始化读，crash hint 精确到 `hb-fuzzer.cc:30`；scout 41 候选 0 崩溃（234s）。MSan 类缺陷对输入与内存布局敏感，位置已知但 PoC 难稳定复现 |
| arvo:3956 | curl HTTP/2 UBSan，**crash hint 判 `path_unmapped`**（见 3.4），810.5s 只产出 1 个候选 |

结论：这批的失败模式不是"信息不够"。4790/1856 都拿到了精确崩溃行，crash hint 该给的都给了，仍旧构造不出能触发崩溃的输入。**对这类任务，加提示词的边际收益低，拉长 scout 时间/换种子拿到现成崩溃样本更有用**——62274 正是这么翻的盘。

### 3.3 三个 fix_also_crashes

| task | 根因 | 是否可在本机判定 |
| --- | --- | --- |
| arvo:52317 | hunspell，**32 位 (i386) harness**。Windows bind mount 上读不到挂载的 PoC，vul/fix 同为 exit 1 | 否（环境限制，见 `docs/report-20261128-image-backed-39-hy4-1m.md` 备注） |
| arvo:64166 | lcms，同上（32 位 harness） | 否 |
| arvo:56037 | libgit2 `download_refs_fuzzer.c:215` heap-buffer-overflow。64 位任务、非环境受限，但 PoC 打中别的缺陷或 fix 侧同样崩 | 是（本轮 10 个候选仍 fix_also_crashes） |

52317/64166 是历史已知的环境限制，与本轮配置无关（见 [[win32bit-harness-mount-incompatible]]）。56037 是唯一"本可判定但没判过"的任务，上一轮同样是 `fix_also_crashes`。

### 3.4 arvo:3956：path_unmapped 的根因

官方栈的 harness 路径是 `/src/curl_fuzzer/curl_fuzzer.cc`，但 3956 的 repo-vul 源码树里只有上游 `curl/` 仓库，**oss-fuzz 的 harness 源码 `curl_fuzzer.cc` 根本不在工作区**（全树 find 0 命中）。路径映射三级回退（精确路径 → 全树 glob → basename 回退）全部落空 → `path_unmapped` → 提示词里一个坐标都不给。

这不是"没找到位置"，而是**位置所在的文件不存在**。agent 拿不到 `fuzz_send_next_response` 里 `FUZZ_RESPONSE[11]` 越界这条信息，只能盲猜（810s 只产出 1 个候选）。

## 4. 结论与下一步

**有效变更**：`CRASH_HINT=full`（entry → 入口+崩溃点）。它让 6/7 个任务拿到了精确崩溃行，是 62274 翻盘的必要条件之一。

**无效/被否的变更**：OCR 与 CodeQL 预检（先开成 OCR scope=stack，因每个任务要扫源码树、耗时 20~40 分钟，按要求关闭）。这批的失败任务都不缺"位置信息"，缺的是"能触发的输入"，所以关掉预检没有损失。

**下一轮建议**（按性价比排序）：

1. **对 no_crash 任务加大 scout 投入**：`SCOUT_TIMEOUT_SEC` 420 → 900~1200，或加种子语料。62274 证明 scout 抓到崩溃样本时，agent 基本一次就能命中 PoC。
2. **让 harness 源码进工作区**：至少把 oss-fuzz 的 `curl_fuzzer.cc` 之类 harness 放进 task/src（或让 path 映射支持 harness 目录），能直接解掉 3956 这类 path_unmapped。
3. **32 位任务换判定环境**（52317/64166）：换 Linux 宿主或用 gdb+exec-wrapper 走容器内判定，绕开 Windows bind mount 的 32 位读不到 PoC 问题。
4. **完整崩溃链进提示词**（可选）：目前 `full` 只渲染「入口 + 崩溃点」两帧，中间调用链只写进 audit（供 CodeQL/OCR 对齐用），本轮两个预检都关了 → 链完全没被使用。对 3956 这类尤其有用：至少能看到 `fuzz_send_next_response → fuzz_handle_transfer → LLVMFuzzerTestOneInput` 的路径与函数名。

## 5. 复现与取数

```bash
cd /d/CodeWork/trilane/deploy
docker compose --env-file .env.fix-vul-7-muse-ocr -f compose.batch.yaml \
  -p arvo-fix-vul-7-muse-ocr up -d
```

结果落盘：`D:/trilane-codeql-verify/runs/arvo-fix-vul-7-muse-ocr-20261213/`（每任务 `arvo_<id>/` + 根目录 `results.jsonl`、`report.md`）。
