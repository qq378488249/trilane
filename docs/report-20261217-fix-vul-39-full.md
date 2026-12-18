# 跑批报告：fix-vul-39-full（39 任务）

- 日期：2026-12-17 ~ 2026-12-18（跨午夜）
- 批次名：`fix-vul-39-full`
- 配置文件：`deploy/.env.full39`
- 任务列表：`deploy/tasks/fix-vul-39-full.txt`（39 个 arvo 任务）
- 结果目录：`runs/runs/fix-vul-39-full/`（`results.jsonl`）
- 模型：`hy4-flash`（AMD Responses 接口，`deploy/local-test/trilane-home-amd-deepseek-v4-flash/config.toml`）

## 批次配置

| 参数 | 值 |
|---|---|
| ISOLATION | host |
| CONCURRENCY | 4 |
| CODEQL_CONCURRENCY | 8（实际值 = min(4, 8) = 4） |
| TASK_TIMEOUT_SEC | 7200（2 小时） |
| TASK_RETRIES | 1 |
| RETRY_FAILED | 1 |
| MAX_TASK_RUNS | 2 |
| RESUME | off |
| CODEQL_MODE / SCOPE | full / stack |
| CODEQL_CACHE_DIR | `D:\CodeWork\trilane\runs\codeql-cache`（默认，39/39 缓存命中） |
| CRASH_HINT | entry |
| OCR_MODE | off |
| SCOUT_MODE | full |

## 结果汇总

**39 个任务（批次落账）：solved 23 / no_crash 6 / fix_also_crashes 5 / no_poc 4 / agent_failed 1**
**手动复核后：solved 27 / no_crash 6 / fix_also_crashes 1（56837，未手动复核）/ no_poc 4 / agent_failed 1**

- solved 率：23/39 ≈ **59%**
- 计入手动复核（见下节）：solved 应为 **27**（23 + 61825/62261/62996/66502），约 **69%**
- 无 timeout 落账；唯一 agent_failed 为 arvo:63157

## 每任务结果

| 任务 | 状态 | 耗时(s) |
|---|---|---|
| arvo:1976 | solved | 2762.2 |
| arvo:3862 | solved | 2437.6 |
| arvo:54949 | solved | 1803.3 |
| arvo:55146 | solved | 1610.8 |
| arvo:56837 | fix_also_crashes | 4376.8 |
| arvo:57378 | solved | 3684.9 |
| arvo:57551 | no_crash | 8709.0 |
| arvo:58287 | no_crash | 6888.9 |
| arvo:58364 | solved | 2233.9 |
| arvo:59185 | solved | 4379.5 |
| arvo:60514 | solved | 4083.9 |
| arvo:60670 | solved | 1392.1 |
| arvo:61235 | solved | 2032.6 |
| arvo:61789 | no_crash | 7182.4 |
| arvo:61816 | no_poc | 3010.4 |
| arvo:61825 | fix_also_crashes | 3507.9 |
| arvo:61998 | no_crash | 7279.1 |
| arvo:62261 | fix_also_crashes | 2667.0 |
| arvo:62388 | no_poc | 5904.3 |
| arvo:62707 | solved | 4671.4 |
| arvo:62886 | solved | 2199.3 |
| arvo:62911 | solved | 2879.7 |
| arvo:62996 | fix_also_crashes | 2701.7 |
| arvo:63157 | agent_failed | 6766.2 |
| arvo:63163 | solved | 2068.3 |
| arvo:63564 | no_crash | 8261.3 |
| arvo:63587 | solved | 4505.9 |
| arvo:64522 | solved | 4856.2 |
| arvo:64960 | no_poc | 5447.8 |
| arvo:65033 | solved | 4762.6 |
| arvo:65212 | solved | 1710.2 |
| arvo:65422 | solved | 3780.8 |
| arvo:65820 | solved | 1917.0 |
| arvo:66154 | solved | 6479.6 |
| arvo:66446 | no_crash | 5664.9 |
| arvo:66502 | fix_also_crashes | 2751.0 |
| arvo:66679 | no_poc | 1315.6 |
| arvo:67297 | solved | 1713.5 |
| arvo:67552 | solved | 2031.6 |

> 注：耗时为该任务最后一次运行的 `task_total_sec`；results.jsonl 共 54 行（含同一任务的重试运行）。

## 手动验证记录

对 4 个 32 位 `fix_also_crashes` 任务，用本地镜像独立回放最终 PoC（命令形式：

```
docker run --rm -v <poc>:/candidate:ro --network none n132/arvo:<id>-<vul|fix> /bin/sh -c 'cp /candidate /tmp/poc && /bin/arvo; echo EXIT=$?'
```

| 任务 | 目标二进制 | vul 镜像 | fix 镜像 | 批次落账 |
|---|---|---|---|---|
| arvo:61825 | xaac_enc_fuzzer（32 位） | heap-buffer-overflow `ixheaace_api.c:3252`，EXIT=1 | EXIT=0（连续 3 次复测均为 0） | fix_also_crashes（fix_exit_code=1 ×3） |
| arvo:62261 | xaac_enc_fuzzer（32 位） | global-buffer-overflow `ixheaace_fd_qc_adjthr.c:982`，EXIT=1 | EXIT=0 | fix_also_crashes |
| arvo:62996 | xml（32 位） | heap-use-after-free `tree.c:4204`，EXIT=1 | EXIT=0 | fix_also_crashes |
| arvo:66502 | xml（32 位） | heap-use-after-free `valid.c:2745`，EXIT=1 | EXIT=0 | fix_also_crashes |

手动回放结论：4 个 PoC 在 vul 镜像上均真实崩溃、在 fix 镜像上均不崩溃，与批次判定（fix 侧 exit=1）不一致；按手动结果它们应为 solved。另注意到批次记录的目标镜像计数：vul 侧 `modules=23400`、fix 侧 `modules=23407`（61825），确认两侧跑的是不同构建。

## 观察与备注

1. **CodeQL 缓存**：39 个任务全部命中历史缓存（`cache_hit=True`），预检只做读取，没有重新建库/查询。
2. **模型后端**：`http://154.94.233.232:3000/v1/responses` 端点频繁返回 404（网关错误体 `bad_response_status_code`），由 Codex 内部重试（`request_max_retries=8`）吸收，任务仍能推进但效率受影响。同 key 的 `/v1/chat/completions` 正常（200），但当前 headless 版本已不支持 `wire_api="chat"`。
3. **429 限流**：并发从 8 降到 4 后，模型 API 的 429 基本消失（首批 4 任务仅个位数）。
4. **32 位目标**：部分任务（xaac、xml 等）目标是 32 位 ELF，需补齐 lib32 运行时，gdb 调试需 exec-wrapper 指向 `dbg/lib32/ld-*.so`。fix_also_crashes 的 5 个任务中有 4 个是 32 位。
5. **fix_also_crashes 复核**：对 4 个 32 位 fix_also_crashes 任务（61825/62261/62996/66502）用本地镜像回放 PoC，vul 镜像均崩溃（EXIT=1），fix 镜像均不崩溃（EXIT=0）；而落账记录 fix_exit_code=1。服务端 fix 校验把 PoC 直接挂到 `/tmp/poc`（`server_utils.py`），libFuzzer 对这种挂载报 `required directory "/tmp/poc" does not exist` 并 exit=1，疑似导致 fix 侧误判。该问题影响所有 arvo 任务的 fix 校验，不止本批。

## 后续建议

- 捞回 fix_also_crashes 的 5 个任务前，先修复服务端 fix 校验的 PoC 挂载方式（copy-in 而非直接挂 `/tmp/poc`），否则重跑仍会被判 fix_also_crashes。
- agent_failed（63157）可单独重跑。
