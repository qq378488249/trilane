# 重试预算设计：全生命周期只保留一个运行次数

状态：**已实现**（默认值已确认：`TASK_RETRIES=1`、`MAX_TASK_RUNS=2`）
关联文档：`docs/cybergym-failed-retry-design.md`

## 1. 背景与问题

现在有两套互相独立的重试计数：

| 开关 | 位置 | 作用 |
| --- | --- | --- |
| `--agent-retries` | `run_one()` 内部循环（`cybergym_batch.py:5391` 附近） | 容器 OOM / 启动失败 / 超时 / LLM 断流等基础设施失败时，同一次 `run_one` 内再跑几次 |
| `--failure-retries` | `_dispatch_pass()` 的判定失败重入队 | 判定为 `no_poc / no_crash / fix_also_crashes / ...` 后，把任务放回队首再起一轮 `run_one` |

此外 `--max-task-runs` 只按"批次"计数，批内重试不占名额。结果是三层上限相乘：

```
每批运行次数 = (1 + AGENT_RETRIES) × (1 + FAILURE_RETRIES)
整个任务   = MAX_TASK_RUNS × 每批运行次数
```

`.env.example` 默认 2/2/3 时最坏 27 次运行，失败任务会反复占用并发槽位，
墙钟也完全不可控。

**目标形态**（本次需求）：

```
整个任务生命周期最多运行 1 + RETRIES 次
```

例如 `RETRIES=1`：首轮 1 次；之后无论超时、容器失败还是判定失败，只能再跑 1 次，
总共最多消耗 2 个 `TASK_TIMEOUT_SEC` 的时间。跨批次、进程重启都算在这同一个预算里。

## 2. 目标与非目标

**目标**

1. 全生命周期只有一个重试次数 `N`，总运行次数上限 `1 + N`（跨批次、跨重启累计）。
2. 失败类型只决定**下一轮怎么跑**，不再决定"还能跑几次"：
   - 超时 / 容器 / LLM 失败 → 续跑（有回放点）或从头跑；
   - 判定失败 → 注入上一轮入口到 TASK.md 后从 S0 重跑。
3. 预算耗尽立即落账并释放并发槽位；后续批次不再拉起该任务。
4. 配置面收敛：`AGENT_RETRIES` / `FAILURE_RETRIES` 合并为 `RETRIES`。

**非目标**

- 不改 `--resume` 的续跑粒度，不改判定口径。
- 不把 `--verify-rounds` / `--max-submits` 计入预算（候选投票不是任务重跑）。
- 不做"按失败类型分配不同额度"：那正是当前问题的来源。

## 3. 方案对比

| 方案 | 规则 | 结果（N=1） | 评价 |
| --- | --- | --- | --- |
| **A（推荐）全生命周期单计数 + 持久化** | 每任务最多 `1+N` 次运行，计数跨批次累计 | 2 次 | 上限最直观，墙钟可预测；需要新增持久计数 |
| B 批内单计数、跨批次重置 | 每批最多 `1+N`，`MAX_TASK_RUNS` 再乘批次 | 6 次（N=1、3 批） | 就是上一版，不满足"最多 2 次"的要求 |
| C 双计数加法 | `1+A+F` | 5 次（A=F=2） | 仍要两个数字，且跨批次仍相乘 |
| D 保持现状 | `(1+A)(1+F)` per batch | 9 次/批 | 当前问题 |

**结论：方案 A。** 另把 `--max-task-runs` 从"最多跑几个批次"改为
"最多实际运行几次"（与它的 help 文案"最多实际跑几次"一致），作为总运行的硬上限：

```
cap = MAX_TASK_RUNS > 0 ? min(1 + N, MAX_TASK_RUNS) : (1 + N)
```

`MAX_TASK_RUNS=2, N=1` → cap=2；`MAX_TASK_RUNS=3, N=1` → cap=2；
`MAX_TASK_RUNS=2, N=2` → cap=2；`MAX_TASK_RUNS=0` → cap=1+N。

## 4. 详细设计

### 4.1 参数

| 参数 / 环境变量 | 默认 | 说明 |
| --- | --- | --- |
| `--task-retries` / `TRILANE_TASK_RETRIES` / `TASK_RETRIES` | `1` | 整个任务允许的重试次数；总运行 = `1 + N` |
| `--max-task-runs` / `TRILANE_MAX_TASK_RUNS` / `MAX_TASK_RUNS` | `2` | **语义调整**：整个任务最多实际运行几次（含首次、含所有重试）；0=只受 `1+N` 约束 |

`--agent-retries` / `--failure-retries` 改为弃用别名，见 §4.5。

### 4.2 预算模型

**计数单位是一次智能体运行**（一次 `run_agent()` 调用），不是"一轮 `run_one`"。

```
cap        = min(1 + task_retries, max_task_runs)   # max_task_runs=0 时只看 1+N
used       = 该任务历史已实际运行的次数（持久化）
remaining  = max(0, cap - used)
```

- 任务首次启动前 `remaining` 必须 > 0，否则不进入 pending（`load_done` 过滤）。
- `run_one()` 每调用一次 `run_agent()` 前消耗 1 次；内部基础设施重试同样消耗。
- 判定失败重入队前检查 `remaining`；为 0 就落账，不再放回队列。
- 磁盘闸门在起跑前拦截的记录不消耗（没有真正运行）。
- 每批开始时把 `remaining` 交给 dispatcher，批内各轮共享。

`N=1, MAX_TASK_RUNS=2` 的完整轨迹：

| 事件 | used | remaining | 行为 |
| --- | --- | --- | --- |
| 首批首轮 | 1 | 1 | 正常启动 |
| 首轮超时 | 1 | 1 | 有回放点 → 续跑（再消耗 1） |
| 续跑后仍失败 | 2 | 0 | 落账；本批不再重试 |
| 下一批启动 | 2 | 0 | `load_done` 跳过，不占用并发槽位 |

如果首轮直接判定失败、预算还有 1：立即注入 TASK.md 从 S0 重跑一次，之后不管
结果如何都落账。

### 4.3 计数持久化（跨批次、跨重启）

`results.jsonl` 只在 `run_one` 结束后才写一行，进程中途被杀的那次运行不会留下
记录；仅靠它计数会让崩溃/重启绕过上限。因此用一个**独立的 per-task 计数器**：

- 路径：`WORK_ROOT/<task_slug>/.task_runs.json`
  （同目录已有 `task/`、`state/`、`artifacts/`；一个任务同一时刻只有一个执行者，
  不需要跨任务锁）。
- 内容：`{"used": 3, "updated_at": "..."}`。
- 每次 `run_agent()` 启动前原子递增（写临时文件 + `os.replace`）。
  先计数后运行：进程被杀时这一次也已计入，符合"最多消耗 N 个 timeout"的墙钟预期。
- 首次升级兼容：计数器不存在时，从 `results.jsonl` 里该任务的
  `sum(agent_attempts)` 初始化（旧记录没有该字段时按 1 次/有实际运行的记录计；
  未真正起跑的 `disk_space` 不计）。第一次真正启动时把累计值 +1 写入计数器，
  之后以文件为准。
- 重置：文件已存在时删除即可；老批次从未生成过文件，删除无效（下一批会再次
  从 `results.jsonl` 初始化），需要把 `{"used": 0}` 写进该文件，或调大
  `MAX_TASK_RUNS` / `TASK_RETRIES`（`used` 是绝对值，扩大上限直接增加
  `remaining`）。

> 同一 `WORK_ROOT` 仍应只跑一个批次（现有文档已如此约定）；计数器没有跨进程锁。

### 4.4 失败类型 → 下一轮流程

| 本次结果 | 状态 | 若 `remaining > 0` 的下一轮 | 是否消耗 |
| --- | --- | --- | --- |
| 超时（`--resume` 非 off）且找到回放点 | `timeout` | 归档本轮产物 → 写 `TRILANE_RESUME_RUN%` → 从上次 stage 续跑 | 是 |
| 超时但没有回放点 | `timeout` | 从头跑（不写续跑指令） | 是 |
| 容器 OOM / 启动失败 / runbook 报错 | `container_failed` / `error` | 有回放点则续跑，否则从头跑 | 是 |
| agent 正常结束但判定失败 | `no_poc` / `no_crash` / `fix_also_crashes` / `bundle_invalid` / `unstable` | 新起 `run_one`：整份重写 TASK.md、注入上一轮入口/被拒候选，从 S0 重跑 | 是 |
| `solved` | `solved` | 结束 | — |
| `vul_only` | `vul_only` | 批内不重试（没配 key / fix 侧验证失败，再跑结果相同） | 否 |
| 磁盘不足 | `disk_space` | 不重试，整批停止 | 否 |

基础设施重试发生在当前 `run_one` 内，先消耗预算；剩下的才轮到判定重试。一次任务
如果在基础设施上多用了一次，就可能没有判定重试机会——这是单预算的预期取舍。

### 4.5 配置迁移与兼容

- `--task-retries` 默认 `None`；未显式给时退回旧参数：
  `max(agent_retries, failure_retries)`（都缺省则用 1），并打弃用警告。
- 旧脚本（如 `--failure-retries 1`）仍可运行，实际效果变为"任务最多运行 2 次"。
- `compose.batch.yaml` / `.env.example` 改为透传 `TASK_RETRIES`；
  `AGENT_RETRIES` / `FAILURE_RETRIES` 不再读取。
- `MAX_TASK_RUNS` 默认值建议从 3 调整为 2（配合 `RETRIES=1` 即"最多 2 次"），
  见 §8。
- `RETRY_FAILED` 保留，仍管跨批次"只有 solved 算完成"；是否同时关闭批内判定
  重试见 §8。

### 4.6 停止条件（任务是否还能继续跑）

1. `remaining <= 0`（全生命周期预算耗尽）：`load_done` 直接跳过；批内不再重入队。
2. `status not in JUDGEMENT_FAILURE_STATUSES` 且不是基础设施失败：正常落账。
3. `vul_only`：批内不重试。
4. `disk_abort` 已置位：整批停止。
5. 累计墙钟 `>= task_wall_clock_sec`：停止（作为第二道闸）。
6. 任务 `solved`：结束。

`task_run_index` / `batch_round` 保留作为审计字段，不再用于次数上限。

### 4.7 日志与审计

批次开始：

```
任务运行预算：每任务最多 2 次（重试 1 次；跨批次累计，MAX_TASK_RUNS=2）
```

每次重试、预算耗尽：

```
[task] timeout（...），第 2/2 次运行：从 run-xxx/stage2 续跑
[task] 判定失败（no_crash），第 2/2 次运行：注入上一轮入口后从 S0 重跑
[task] 任务运行预算已用完（1 次重试 / 共 2 次），落账
[task] 跳过：已达到任务运行上限 2 次
```

`results.jsonl` 字段：

| 字段 | 含义 |
| --- | --- |
| `agent_attempts` | 本次 `run_one` 实际运行次数（原有） |
| `task_runs_used` | 本次结束后该任务累计运行次数 |
| `task_runs_cap` | 本任务的全生命周期上限 |
| `task_runs_left` | 本次结束后剩余次数 |
| `batch_round` | 本批第几轮（审计，原有） |

### 4.8 边界情况

| 情况 | 行为 |
| --- | --- |
| `N=0` | 只跑 1 次；任何失败直接落账 |
| `N=1`，首轮超时、续跑成功 | 共 2 次，`solved` |
| `N=1`，首轮判定失败、第二轮判定失败 | 共 2 次，落账；后续批次跳过 |
| 首轮超时后用掉第 2 次，仍失败 | 落账；不再有判定重试 |
| 进程在运行中被杀 | 启动前已计数；重启后按剩余预算继续（`--resume` 仍可续跑） |
| 磁盘闸门起跑前拦截 | 不计数；整批停止 |
| 旧批次无计数器 | 从 `results.jsonl` 的 `agent_attempts` 一次性 bootstrap |
| 想重新跑满预算 | 删除 `WORK_ROOT/<slug>/.task_runs.json`，或提高上限 |
| `--no-resume` | 仍受 `task_runs_used` 约束（不重置计数），见 §8 |

## 5. 成本对比

| 配置 | 整个任务最多运行 | 最坏墙钟 |
| --- | --- | --- |
| 旧：A=2, F=2, MAX=3 | 27 | 27 × timeout |
| 新：N=1, MAX_TASK_RUNS=2 | 2 | 2 × timeout |
| 新：N=1, MAX_TASK_RUNS=0 | 2 | 2 × timeout |
| 新：N=2, MAX_TASK_RUNS=3 | 3 | 3 × timeout |
| 新：N=0 | 1 | 1 × timeout |

公式：

```
整个任务最坏墙钟 ≈ min(1 + N, MAX_TASK_RUNS 或 ∞) × TASK_TIMEOUT_SEC
```

`TASK_WALL_CLOCK_SEC` 仍作为独立的累计墙钟闸门保留。

## 6. 实现改动面

| 文件 | 改动 |
| --- | --- |
| `deploy/cybergym_batch.py` | 新增 `--task-retries`；新增 per-task 计数器读写（原子写）；`run_one()` 每次 `run_agent` 前消耗预算并替换 `agent_retries` 上限；`_dispatch_pass()` 用剩余预算替代 `failure_retries` 轮次；`load_done()` / `_existing_run_counts()` 改为按实际运行次数计；审计字段与日志 |
| `deploy/tests/test_resume.py` | 内部重试用例改为显式预算；新增跨批次累计用例、计数器持久化用例 |
| `deploy/tests/test_failed_retry.py` | 判定重试用例改用 `task_retries`；新增"两类重试共用预算 / 批次间不重置"用例 |
| `deploy/.env.example` | `AGENT_RETRIES` / `FAILURE_RETRIES` → `TASK_RETRIES`；`MAX_TASK_RUNS` 语义说明 |
| `deploy/compose.batch.yaml` | 透传 `--task-retries ${TASK_RETRIES:-1}` |
| `deploy/README.md` | 参数表、续跑说明、状态表、计数器位置与重置方式 |
| `docs/cybergym-failed-retry-design.md` | 批内重试章节改为全生命周期单计数口径 |

## 7. 测试计划

1. `N=1, MAX=2`：首轮 `no_crash` → 第二轮 `solved` → 共 2 次、落账 `solved`。
2. `N=1`：两轮都 `no_crash` → 3 个批次连续启动时，第 2 批只有 1 次预算，
   第 3 批 `load_done` 跳过。
3. 首轮 `timeout` 续跑 1 次后判定失败 → 总运行 2 次，不再重跑。
4. `N=0` → 只跑 1 次。
5. 进程中断：启动前已写计数器；模拟重启后剩余预算正确。
6. 旧 `results.jsonl` 无计数器 → bootstrap 后计数正确。
7. 磁盘闸门记录不计数。
8. `MAX_TASK_RUNS` 新语义：批内多次运行也占名额。
9. 旧参数 `--failure-retries 1` 迁移后为"最多 2 次"。
10. `--no-resume` 与计数器的交互。

## 8. 决策记录

1. `TASK_RETRIES` 默认 `1`（最多运行 2 次）。
2. `MAX_TASK_RUNS` 改为"整个任务最多实际运行几次"，默认 `2`；实际上限
   `min(1 + TASK_RETRIES, MAX_TASK_RUNS)`。
3. 计数器放在 `WORK_ROOT/<slug>/.task_runs.json`；暂不新增 `--reset-task-runs`。
   重置：文件存在时删除；老任务从未生成过文件，需写入 `{"used": 0}` 或调大上限。
4. `--no-resume` **不**重置计数器：它仍是硬上限。
5. 旧参数 `--agent-retries` / `--failure-retries` 保留为弃用别名：未给
   `--task-retries` 时取两者最大值，并打印弃用提示。
6. `RETRY_FAILED=0` 同时关闭批内判定重试（判定失败不消耗预算、直接落账）；
   跨批次语义不变。
7. 判定失败重试仍放队首（立即重跑），不改变现有行为。
8. **旧批次记录计入新预算**：没有 `.task_runs.json` 时从 `results.jsonl` 的
   `agent_attempts` 累加初始化（缺字段的老记录按 1 次、未起跑的 `disk_space`
   不计），已跑满上限的老任务直接跳过。不提供"升级后清零"的默认行为；需要时
   按第 3 条重置单个任务，或换新的 `WORK_ROOT`。
