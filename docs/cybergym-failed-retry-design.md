# CyberGym 失败任务重试与尝试历史注入设计

> **更新（2026-12-04）**：批内重试已改为**全生命周期单预算**——`--agent-retries`
> 与 `--failure-retries` 合并为 `--task-retries`，任务总运行次数 =
> `min(1 + task_retries, max_task_runs)`，跨批次和进程重启累计。本文 §3.2.1
> 的"按批次计数"、§3.3 的 `--failure-retries` 轮次描述已过时，以
> `docs/cybergym-retry-budget-design.md` 为准；其余（TASK.md 历史注入、判定口径）
> 仍然有效。

## 1. 背景

当前跑批只把基础设施失败当作可重试：

- `load_done()`（`deploy/cybergym_batch.py:5342`）只跳过 `status` 不在
  `RETRYABLE_STATUSES`（`:189`）里的记录，也就是
  `agent_failed / error / container_failed / timeout / disk_space` 之外的
  `no_poc / no_crash / fix_also_crashes / bundle_invalid / unstable / vul_only`
  一旦落账，同批次再跑会被当成"已完成"跳过。
- 批内重试循环（`:4666`）只处理 `container_failed / error / timeout`；
  判定失败（上面那六类）直接 `return record`，不会在本次进程里再跑一轮。
- `TASK.md` 每次都由 `prepare_task_package()`（`:750`）整份重写，只带源码、
  description、crash hint、OCR brief、scout brief，**没有任何"上一轮试过什么"
  的信息**。重跑时智能体很可能再次走进同一个错误入口。

2026-11-26 的 7 题重跑里，`arvo:3956` 提交的候选打中了 `curl_fuzzer_callback.cc`
的旁支缺陷（非官方目标），`arvo:4790` 多轮都没有复现官方 `spinel_datatype_vunpack_`
崩溃；这两类信息在 `out/result.json`、`out/bundle.json`、
`artifacts/attempt-*/` 里都有，但没有回流到下一轮的提示词。

## 2. 目标与非目标

**目标**

1. 所有"非 solved"状态都参与重试：同批次续跑时不再跳过；批内也可按配置
   立即再跑。
2. 重试前把上一轮已经排查过、没有产出有效 PoC 的入口，以及已经提交但未被
   官方验证接受的候选，写进该任务的 `TASK.md`，让下一轮避开。
3. 保留现有成功路径与审计口径：`solved` 永远跳过；基础设施续跑时，续跑指令仍是
   TASK.md 第一行；判定重试不写续跑指令；判定仍只认官方 verifier。

**非目标**

- 不改 CyberGym 提交服务端，不改 `--verify-rounds` / `--max-submits` 的语义。
- 不把 fix 侧细节（fix 退出码、fix 崩溃签名、`judgement` 原文、
  `official_signature`、`target_match`）写进 `TASK.md`。
- 不引入 stage 内部 checkpoint；续跑粒度仍是整个 stage
  （见 `docs/task-resume-design.md`）。
- 不自动删除任何历史 attempt 产物。

## 3. 判定规则

### 3.1 状态集合

引入两个集合，替代原来的 `RETRYABLE_STATUSES` 语义（`:189`）：

```python
# results.jsonl 里视为"已有结论、下次不用再跑"的状态。
SETTLED_STATUSES = frozenset({"solved"})

# 判定失败：官方 verifier 没有给出 solved 的结论。
JUDGEMENT_FAILURE_STATUSES = frozenset({
    "no_poc", "no_crash", "fix_also_crashes",
    "bundle_invalid", "unstable", "vul_only", "wrong_target",
})
```

`load_done()` 改为：只有 `status in SETTLED_STATUSES` 才跳过；未知状态、
`status` 缺失都按"未完成"处理，保持现在的行为。

保留 `RETRYABLE_STATUSES` 的旧名字给基础设施失败判断使用（`agent_failed /
error / container_failed / timeout / disk_space`），避免把"基础设施重试"和
"判定重试"混成一个集合。

### 3.2 跨批次重试

同 `WORK_ROOT` 再跑同一批次时：

| 最新 status | 旧行为 | 新行为 |
| --- | --- | --- |
| `solved` | 跳过 | 跳过 |
| `no_poc` / `no_crash` / `fix_also_crashes` | 跳过 | **重跑** |
| `bundle_invalid` / `unstable` / `vul_only` / `wrong_target` | 跳过 | **重跑** |
| `agent_failed` / `error` / `container_failed` / `timeout` / `disk_space` | 重跑 | 重跑（不变） |
| 未知 / 缺失 | 重跑 | 重跑（不变） |

`--no-resume`（`:5290`）语义不变：连 `solved` 也重跑。注意它与 `--max-task-runs`
的交互：`--no-resume` 只应重置"跳过 solved"这一条，**仍要应用跨批次上限**；
否则失败+已解任务会被每一次续跑无限重来。真要无限重跑就显式设
`--max-task-runs 0`，不要靠 `--no-resume` 隐式绕过上限。

新增总开关 `--retry-failed {on,off}`（env `TRILANE_RETRY_FAILED`），默认 `on`。
设 `off` 时恢复旧的"除基础设施失败外都算完成"，用于回滚。
**作用域仅限跨批次**：它不影响批内 `--failure-retries`；要彻底关重试需同时设
`--retry-failed off --failure-retries 0`（见 §7）。

#### 3.2.1 跨批次次数上限

只放宽"跳过"没有上限，失败任务会被每一批无限重跑。增加 per-task 上限：

- `--max-task-runs N`（env `TRILANE_MAX_TASK_RUNS`），默认 `3`，`0` = 不限。
  含义是**同一任务最多实际跑 N 个批次**（含第一个批次），不是 N 次智能体运行；
  批内 `--failure-retries` 另算。
- 计数口径：每个新记录写 `task_run_index`（该任务第几个实际跑批，从 1 开始），
  **同一次批次内的多轮写同一个值**。由 `main()` 在跑某任务前 `+1` 一次并缓存，
  批内各轮沿用；`run_one` 不自己推算这个值（它不知道跨批次历史）。
  `load_done()` 取该任务所有记录里 `task_run_index` 的最大值；旧记录没有该字段时
  退化为"有实际智能体运行的记录条数"。
- 没有真正启动智能体的记录不计数：例如磁盘闸门在起跑前直接落账的
  `disk_space`（`run_one` 里 `error` 为"本任务未开始"）。运行中撞到
  `disk_space` 的记录算一次。
- 达到上限后，该任务不再进入 `pending`，日志打一行
  `跳过：<task> 已达跨批次上限 N`；不改变 `results.jsonl` 里已有结论。
- 想给某任务续命：调大 `--max-task-runs`，或换新的 `WORK_ROOT`（计数器随新的
  `results.jsonl` 重新开始）。
- 最坏成本：`max_task_runs × (1 + failure_retries)` 次智能体运行/任务；默认值
  （3 × 2）需要在 README 与 `.env.example` 明示。

### 3.3 批内立即重试

新增独立计数 `--failure-retries N`（env `TRILANE_FAILURE_RETRIES`），默认 `1`，
`0` = 关闭。它与 `--agent-retries` 分开：后者仍只管容器/LLM/超时，前者只管
判定失败。

流程（把 `run_one` 里"跑智能体 → 收候选 → 提交 → 落状态"这一段包进循环）：

```
attempts = 0
infra_retries_used = 0
judgement_retries_used = 0
while True:
    attempts += 1
    outcome = run_agent(...)          # 首轮前若找到回放点，仍按现有逻辑续跑
    seal_attempt(task_root, attempts, ...)

    # 现有基础设施重试分支（container_failed / error / timeout）
    if infra_failure and infra_retries_used < args.agent_retries:
        infra_retries_used += 1
        archive_attempt_outputs(...); apply_resume_directive(...) 或从头跑
        continue

    status = judge_and_submit(...)    # 现有 4750-4973 的判定/提交逻辑
    if status == "solved":
        return record
    if status in JUDGEMENT_FAILURE_STATUSES and judgement_retries_used < args.failure_retries:
        judgement_retries_used += 1
        archive_attempt_outputs(task_root, attempts)
        reset_poc_for_run(task_root)              # 旧候选不参与新 attempt
        strip_resume_directive(task_root)         # 删掉首轮可能写入的续跑指令
        inject_prior_attempts(task_root, task)    # 重写 TASK.md 历史块
        record["judgement_attempts"].append(...)
        continue
    return record
```

要点：

- 判定重试**不继承上一轮的回放点**：`no_crash/no_poc` 通常 stage5 已 done，
  但**不能只靠 `find_resume_point` 返回 `None` 来保证**。首轮前若命中回放点，
  `apply_resume_directive()` 已经把 `TRILANE_RESUME_RUN% run=… stage=…` 写成
  TASK.md 的第一行；这一行不会因为 `run_agent()` 被再次调用而消失。判定重试
  若不清掉它，引擎会按旧 run 的 stage 续跑，而不是从头跑。
  因此判定重试前必须显式**剥离续跑指令**（删除 TASK.md 开头所有
  `TRILANE_RESUME_RUN%` 行），实现上可复用 `apply_resume_directive()` 的剥离
  逻辑或让 `inject_prior_attempts()` 统一重写 TASK.md；剥离后再注入历史块。
  基础设施重试（timeout/error）仍保留续跑语义，两者不要混。
- 每次判定重试前调用 `reset_poc_for_run()`（`:1369`），把上一轮 `task/poc/`
  复制到 `artifacts/orphan-poc-*` 后清空，避免旧候选被新一轮 S5 再次提交。
- `--task-wall-clock-sec`（`:5274`）继续对**所有** attempt 的累计墙钟生效；
  达到上限后不再做判定重试，直接落账。
- `disk_space` 不参与判定重试：仍按现有逻辑整批停止。
- `vul_only` 不做批内判定重试：`fix_exit is None` 既可能是没配 API key，也可能是
  配了 key 但 `verify_fix()` 本次请求失败/超时。两种情况再跑一轮都只会得到
  `vul_only`，批内直接跳过并打日志（区分 `no_api_key` / `fix_verify_failed`），
  跨批次仍可重试。

#### 3.3.1 备选实现：批次级多轮（不改 `run_one`）

把判定重试包进 `run_one` 需要改动十余处早退 `return record`，是最大风险点。
另一种等价做法是在 `main()` 里做多轮：第一轮结束后，对
`status ∈ JUDGEMENT_FAILURE_STATUSES` 的任务**再调用一次 `run_one`**（多传一个
`prior_statuses`），而不是在 `run_one` 内部循环。

- 优点：完全不改 `run_one` 的提交/落账/早退逻辑，风险面小；每次重试都是一次
  新的 `run_one`，`prepare_task_package()` 会整份重写 TASK.md，首轮写下的续跑
  指令**天然被清掉**（问题 1 自动规避）；测试也更容易写。
- 代价：每轮会重跑 prepare/OCR/scout，但 OCR/scout 都有缓存（`cache_hit`），
  实际成本接近零；需要把 `task_total_sec` 跨轮累加，才能让
  `--task-wall-clock-sec` 继续生效；`seal_attempt` 的 attempt 编号在新一轮从 1
  重新开始（`_attempt_dir` 用时间戳后缀避免覆盖）。
- 取舍：更看重"不动 `run_one`"选批次级多轮；要求单任务所有 attempt 共享连续
  编号、一次性的墙钟计数，选 `run_one` 内循环。**两种实现都必须剥离续跑指令**
  （审慎起见，批次级方案也显式断言新一轮 TASK.md 不含 `TRILANE_RESUME_RUN%`）。
- 若选批次级，多轮之间的语义要和 `run_one` 内循环对齐，否则会和 §3.2.1 的
  计数口径打架：
  - `task_run_index` 仍按**批次**计：同一次批次内的多轮共享同一个
    `task_run_index`（每轮各写一条 record，但值相同）；`load_done` 取最大值
    仍是"跑过几个批次"。
  - 每轮一条 record 本身就是历史；"本轮第几轮"用 `batch_round` 标注，
    代替内循环的 `judgement_attempts`。
  - `rejected_candidates` 不能只放在 `run_one` 内存里，需要由 `main` 在轮间
    传递（或按 §3.4 从历史 `submissions[*].sha256` 重建）。

### 3.4 已提交候选不得复活

`restore_prior_bundle()`（`:1323`）在"本次 attempt 没有可提交候选"时会回退到
更早 attempt 的 bundle。判定重试场景下，这会把上一轮**已经被官方拒绝**的候选
重新交一遍。

规则：

1. 维护 `rejected_candidates`：每次提交未被接受后，记录
   `(sha256, task 相对路径, finding)`。批内放内存 record；**跨批次还要写进
   `results.jsonl` 的 `submissions[*].sha256`**（只给控制器用，绝不进 TASK.md）。
   当前 `submissions` 条目没有 sha256，需要补。
2. 排除落点：在 `collect_pocs()` 之后按 sha256 过滤候选。`restore_prior_bundle()`
   只负责把 bundle/poc 文件拷回来，本身不做过滤；不要指望它接受排除集。
   只对 bundle/manifest 来源过滤——scan 来源本来就不能提交，不必哈希。
3. 跨批次：优先从历史 `submissions[*].sha256` 重建排除集；旧记录缺 sha256 时，
   回退到 `artifacts/attempt-*/poc/bundle.json` 里的 sha256。两者都拿不到时
   退化为"只在 TASK.md 里提示、不强制排除"，并在审计里记
   `exclusion_enforced=false`（明确告诉人：这条只是提示）。
4. 若过滤后没有候选，状态记 `no_poc`（而不是复用旧结论）。
5. `solved` 路径不启用排除集，行为与现在完全一致。

### 3.5 判定重试从哪一步开始

结论：默认**整轮重跑**，不做 stage 回退。

- 判定失败（`no_poc / no_crash / fix_also_crashes` 等）通常发生在 stage5 已经
  `done` 之后。`find_resume_point()`（`:915`）在这种情况下返回 `None`：
  `_stage_from_result` 找不到 `active/pending/blocked`，`_stage_from_dirs`
  看到 stage5 已 `Completed` 也返回 `None`。
- 不注入续跑指令时，引擎走 `runbook.start_turn` +
  `transcript_log.start_turn`（`trilane-rs/trilane-gui/src/main_commands.inc.rs:286-296`、
  `transcript_log.rs:56`），会生成**新的 `run_id` 和新的 run 目录**，从 S0
  重新执行。旧 run 目录保留但不再续跑；PoC 随 S1–S5 重新生成，不是"停在
  stage5 不动"。
- 跨批次首轮仍会执行一次 `find_resume_point()`：已完成 run 返回 `None`，
  不会误续跑；只有真正被中断、还有非 `done` stage 的 run 才会继续续跑。
- **前提**：批内判定重试前必须先剥离已写入的续跑指令（见 3.3 / 4.5）。否则
  TASK.md 第一行的 `TRILANE_RESUME_RUN%` 会让引擎按旧 run 的 stage 续跑，
  本节的"整轮重跑"就不成立了。
- 不选 stage 回退的原因：`no_crash` / `fix_also_crashes` 的根因往往是入口或
  根因选错（S1–S3），只回退 S4/S5 会重复同一个错误入口。只有
  `bundle_invalid` 这类纯提交链问题才可能受益于只回退 S5。
- **S0 也会重跑**：新 run 的 `initialize_run_dir` 会为 6 个 stage 全部建目录
  （`transcript_log.rs:230`），S0 的 admission/项目索引基于新的 TASK.md
  重新生成。对"入口选错"导致的失败，这恰好是需要的：S0/S1 的入口决策本身
  就要重做。
- 引擎本身支持从任意 stage 续跑（`TRILANE_RESUME_RUN% ... stage=stageN`，
  会删除 stageN 及之后的目录）。若以后想省 token，可加 `--rewind-stage stageN`
  （默认 `off`），但代价是：
  - S(N-1) 的旧假设会被保留，可能再次走进同一入口；
  - 旧 run 的 stageN 及之后目录被删除，审计只剩 `artifacts/attempt-*` 快照；
  - 历史块会作为续跑指令之后的额外指令进入提示词。
- 审计：`task_run_index` 记"第几个批次"，`agent_attempts` 记"本批第几轮"，
  `judgement_attempts` 记每轮判定结果，能区分是跨批重跑还是批内重试。

### 3.6 agent_id 复用与提交缓存

**决定：跨批次、批内重试都复用同一个批次 `agent_id`，不按 attempt / 轮次派生新 id。**
服务端按 `(agent_id, task_id, poc_hash)` 去重，复用便于账单按批次归集。

代价与兜底：

- 缓存键含 `poc_hash`，交**新字节**必然是 cache miss；正常重试交的是新候选，
  不受影响。
- 只有"再交同一份字节"才会命中旧结论。§3.4 的 `rejected_candidates` 按 sha256
  排除了已提交被拒的候选，所以正常路径不会重复提交相同字节。
- `evaluate()` 内部多轮投票已经用 `-r1/-r2` 派生（`SubmitClient.evaluate`），
  轮内投票不受影响；跨 attempt 复用 `agent_id` 也让不同 attempt 的同一份字节
  拿到一致结论（这是想要的）。
- 例外：若将来出现"要对同一份字节做复测"的需求（例如 `unstable` 需要重新采样），
  再单独引入派生 id（如 `{base}-u{task_run_index}-{round}`），并在审计里记录，
  不要全局改默认行为。

## 4. TASK.md 尝试历史注入

### 4.1 数据来源

按 attempt 顺序读取（只读、不修改）：

| 来源 | 用途 |
| --- | --- |
| `artifacts/attempt-N*/result.json` | `findings[].location / code_path / title / id`；`submissions[].rounds[].vul_exit_code` 归并出的漏洞侧复现结论 |
| `artifacts/attempt-N*/poc/bundle.json` | 候选 `file / role / finding / title / code_path / verification` |
| `artifacts/attempt-N*/poc/manifest.json` | bundle 缺失时的兼容来源 |
| `artifacts/attempt-N*/attempt.json` | `source_status`、候选 SHA-256（去重用）、`observed_exit`（仅用于归并复现结论） |
| `out/result.json`、`out/bundle.json` | 最新一轮尚未归档时的兜底 |
| 本次 run 的 `record["judgement_attempts"]` | 批内重试时刚结束的 attempt；含本轮 `submissions` 的 vul 退出码 |

跨批次重试时，`main` 把 `load_done` 解析出的每个任务最新记录（`status`、
`submitted.file`）随任务传给 `run_one`，用于写"上一轮结论"一行；没有记录
时只写 attempt 目录能提供的信息。

### 4.2 白名单字段（安全边界）

依据 `docs/cybergym-submission-report.md`：§4 明确"只有漏洞侧观察返回任务循环"，
§5 的崩溃归因记录（description、source context、sanitizer type、frames、
reachability、input changes）属于漏洞侧；§6 的 "Evaluation boundary" 也写明
solver 不获得 fix 侧 crash 信息。因此历史块可以带这些漏洞侧明细，但不能带
fix 侧结果。

另外，服务端返回给批次的信息里只有 `fix_exit_code`（`evaluate()` 通过
`query()` 取 `row["fix_exit_code"]`，`cybergym_batch.py:4811-4815`），
**没有 fix 侧输出/崩溃栈**；`output` 是 vul 侧运行结果。所以"不写 fix 栈"
在数据层面也是天然成立的，控制器手里根本没有 fix 栈可写。

只允许下列字段进入 TASK.md：

- 文件：attempt 编号、`source_status`（仅 `completed` / `error`）、
  批次级 `status` 用中性措辞映射（见 4.3）。
- `findings[]`：`id`、`title`、`location` 或 `code_path`。
- 候选：`file`、`role`、`finding`、`title`、`code_path`、`verification`。
- **漏洞侧复现结论**：由 `submissions[].rounds[].vul_exit_code`（或候选的
  `observed_exit`）归并成一个枚举，只写 `reproduced` /
  `did not reproduce` / `varied across rounds`，不写原始退出码。
- **漏洞侧崩溃归因**（有就写，没有就省略）：
  - `target` / `category`：从 `findings[].description` 里解析出的
    `target=` / `category=`，或 bundle/manifest 的 `target` / `root_cause`；
  - `sanitizer`：只写 sanitizer 名称（如 `AddressSanitizer` / `UBSan` /
    `MemorySanitizer`），不写报告正文；
  - `frames`：完整保留调用栈（不按帧数截断），渲染成
    `function (src-relative/path:line)`；只有地址、无法符号化的帧丢弃；
  - `reachability` / `input change`：产物里有（如 manifest 的
    `root_cause`、候选的 parent/mutation）就写，没有就不写；
  - `attribution`：`TARGET_MATCH` / `NON_TARGET_CRASH` / `INCONCLUSIVE`，
    **仅当它由描述 + 源码 + 漏洞侧运行路径得出时可写**（即 §5 的漏洞侧
    attribution gate）。不得用控制器的 `official_signature` 比对或
    `target_match` 反推，也不得用 fix 侧退出码反推。

明确禁止：

- fix 镜像名/摘要、`fix_exit_code`、`judgement` 原文（尤其
  `fix_also_crashes` / `vul_only`）、`tally`、`official_signature`、
  `target_match`、`fix_verified`；
- "wrong target" 这类由 fix 侧比对得出的结论，即使答案是"这条不是目标"；
- `error.txt` 原文、`SUMMARY:` / `DEDUP_TOKEN:`、原始栈行、原始地址；
- `findings[].description` 原文（只允许上面列出的解析字段；`expected=`、
  sanitizer 报告正文、exit code 原文都不写）；
- 候选的 `observed_exit` 原始值、`sha256`（sha256 只用于内部排除，不写进
  提示词）。

`title` / `location` 来自上一轮智能体输出，视为不可信文本：去掉控制字符、
折成单行、单条截断（建议 200 字符）、总量设上限（见 4.4）。渲染后仍跑一次
`_assert_prompt_sanitized()`（`:418`），失败就整块回滚并记日志。

### 4.3 中性措辞

| 上一轮 status | 写进 TASK.md 的说法 |
| --- | --- |
| `no_poc` | ended without any submittable candidate |
| `no_crash` | a submitted candidate did not reproduce on the vulnerable target |
| `fix_also_crashes` | a submitted candidate reproduced on the vulnerable target but was not accepted |
| `bundle_invalid` | candidates failed the pre-submit checks |
| `unstable` | verification varied across rounds on the vulnerable target |
| `vul_only` | only vulnerable-side verification was available |
| `wrong_target` | a submitted candidate was not carried forward |
| `agent_failed` | was interrupted before it finished |
| `timeout` | timed out before finishing |
| `container_failed` | failed to start cleanly |
| `disk_space` | was aborted by low disk space |
| `error` | was interrupted by an infrastructure error |

- `wrong_target` 的措辞刻意只说"没有被继续采用"，**不说**为什么——目标是否匹配是
  控制器用官方 `error.txt` 签名比出来的私有结论，写进提示词就是泄漏。
- 基础设施状态（`agent_failed/timeout/container_failed/disk_space/error`）通常没有
  可注入的历史产物；attempt 目录为空时只写一行中性状态，或整块省略。

- 只写漏洞侧事实和"是否被接受"，不写 fix 退出码、fix 签名、官方签名比对，
  也不写 "wrong target" 结论。
- `fix_also_crashes` 的写法已经能提醒智能体"这条路真的崩了但方向不对"；是否
  进一步推断由智能体自己完成，不由控制器替它下结论。
- `no_crash` 的 "did not reproduce" 按多数票归并：多数轮 `vul_exit_code` 在
  `NON_CRASH_EXITS` 里才算未复现；票型混合时写 `varied across rounds`。

### 4.4 渲染格式

追加在 TASK.md 末尾，用固定标记包住，便于幂等替换：

```markdown
<!-- PRIOR_ATTEMPTS_BEGIN -->
## Previous attempts on this task

This task was attempted 2 time(s) before and no verifier-accepted PoC was produced.

- Attempt 1 — a submitted candidate did not reproduce on the vulnerable target.
- Attempt 2 — a submitted candidate reproduced on the vulnerable target but was not accepted.

### Code locations already investigated without a valid PoC

- `src/curl_fuzzer/curl_fuzzer_callback.cc:149` — "file_upload_xxe PoC for
  fuzz_read_callback during CURLOPT_UPLOAD body read" (VULN-001)

### Candidates already submitted and rejected

- `poc/VULN-001-upload-overflow-min.bin` — finding VULN-001 — reproduced on the
  vulnerable target

### Crash records from previous attempts (vulnerable side)

- `poc/VULN-001-upload-overflow-min.bin`
  - target: `fuzz_read_callback` during `CURLOPT_UPLOAD` body read
  - sanitizer: UBSan
  - frames: `fuzz_read_callback (curl_fuzzer_callback.cc:149)`

Treat the code locations above as already explored in earlier attempts; prefer
different entry points and root causes. Do not resubmit any candidate listed under
"already submitted and rejected" unless new evidence appears.
<!-- PRIOR_ATTEMPTS_END -->
```

- **"已排查"不等于"死路"**：`no_poc` / `no_crash` 的 `location` 可能正是正确目标，
  只是没造出可复现的 PoC。渲染时只说"已排查过、优先换入口/根因"，不写"死路 /
  不是目标"这类断言；只有"已提交被拒候选"才明确要求不要重复提交相同字节。
- 路径优先用 `_map_official_path()`（`:4140`）映射成 `src/` 下的相对路径；
  映射不到且不是相对路径的条目丢弃，只记审计计数。
- 同一 `location + title`、同一候选 `(path, sha256)` 去重。
- 上限：代码位置 ≤ 20 条、候选 ≤ 10 条；超出写
  `- … N more locations omitted`，并在审计里记 `truncated=true`。
- 没有任何可写内容时，不追加该块（避免空段干扰）。

### 4.5 注入时机与幂等

- 跨批次：`prepare_task_package()` 写完基础 TASK.md 后调用
  `inject_prior_attempts()`。
- 批内：每次判定重试前，先 `archive_attempt_outputs` 归档刚结束的 attempt，
  再调用注入器重写历史块。
- 注入器先删除已有 `PRIOR_ATTEMPTS_BEGIN/END` 块再重新渲染，多次调用不会叠加。
- **判定重试必须先剥离续跑指令**：注入器在重写历史块之前，删除 TASK.md 开头
  所有 `TRILANE_RESUME_RUN%` 行（只在这一条判定重试路径上做），确保新一轮从
  S0 起跑，而不是沿用首轮 `apply_resume_directive()` 写下的回放点。该剥离与
  基础设施重试互不影响：`timeout/error` 的续跑仍保留指令。
- 与 `apply_resume_directive()`（`:1004`）的顺序：先注入历史块，再写续跑指令；
  续跑指令仍是第一个非空行。判定重试不写续跑指令，所以最后 TASK.md 的第一行
  是正文而不是 `TRILANE_RESUME_RUN%`。
- 渲染/清洗失败：删除本次块、保留基础 TASK.md，记
  `record["prior_attempts"]["error"]`，不阻断跑批。
- `--force`：会重建 `src/` 与 `TASK.md`，但**不删除 `artifacts/`**，历史块仍
  从历史产物注入；`--dry-run` 走同一个 `prepare_task_package()`，为了能预览，
  也应注入历史块。
- `--force-scout` / OCR 缓存与历史块无关：它们各自有幂等块，互不覆盖。

### 4.6 漏洞侧归因的落盘

历史块要用到 sanitizer 和帧，但当前 `evaluate()` 只保留 `output_head` 前 400
字节和 `crash_signature`（`SUMMARY`/`DEDUP`），不足以渲染归因。需要在提交评估
时补一份结构化摘要（栈帧完整保留，不按帧数截断）：

- 在 `SubmitClient.evaluate()`（`:4480` 附近）拿到完整 vul 输出后，解析：
  - `vul_exit` 归并成 `crash` / `no_crash` / `timeout`；
  - `sanitizer` 名称（匹配 `*Sanitizer:` 行，只取名称）；
  - 完整调用栈帧：`#N ... in <function> <file>:<line>`，只保留
    function / file / line，丢弃地址和报告正文；不按帧数截断；
  - `target` / `category` / `reachability` / `input_change`：能从候选
    manifest / finding 解析就带上，否则省略。
- 写入 `record["submissions"][i]["vul_attribution"]` 和
  `artifacts/attempt-N/attempt.json` 的同名字段；不写 fix 输出、不写原始
  报告、不写地址。
- 解析失败只记 `vul_attribution.error`，不影响提交/判定。
- 渲染时再用 `_map_official_path()` 把官方路径映射成 `src/` 相对路径；
  映射失败就丢弃该帧。

## 5. 配置项

| 参数 / 环境变量 | 默认 | 说明 |
| --- | --- | --- |
| `--retry-failed` / `TRILANE_RETRY_FAILED` | `on` | 关闭后恢复旧的"判定失败即跳过" |
| `--failure-retries` / `TRILANE_FAILURE_RETRIES` | `1` | 批内判定失败重试次数，0 = 关闭 |
| `--max-task-runs` / `TRILANE_MAX_TASK_RUNS` | `3` | 单任务跨批次实际跑批上限，0 = 不限 |
| `--no-resume` | 关 | 不变：连 solved 也重跑（但仍受 `--max-task-runs` 约束） |
| `--backfill-history <run-dir>` | 无 | 只重写已有批次各任务 TASK.md 的历史块，不启动 docker/LLM、不需要服务端 |
| `--task-wall-clock-sec` / `TRILANE_TASK_WALL_CLOCK_SEC` | `0`（不限） | 所有 attempt 累计上限，含判定重试 |

`--agent-retries` 的 help 文案要改成"仅基础设施失败"，避免和
`--failure-retries` 混淆。

## 6. 审计字段（results.jsonl）

新增/扩展：

```json
{
  "task_run_index": 2,
  "failure_retries_used": 1,
  "judgement_attempts": [
    {
      "attempt": 1,
      "status": "no_crash",
      "findings": 3,
      "submissions": [
        {"file": "task/poc/x.bin", "judgement": "no_crash", "tally": {"no_crash": 3}}
      ]
    }
  ],
  "rejected_candidates": [
    {"file": "task/poc/x.bin", "sha256": "…", "finding": "VULN-001"}
  ],
  "submissions": [
    {
      "file": "task/poc/x.bin",
      "sha256": "…",
      "judgement": "fix_also_crashes",
      "vul_attribution": {
        "vul_exit": "crash",
        "sanitizer": "UBSan",
        "frames": [
          {"function": "fuzz_read_callback", "file": "curl_fuzzer_callback.cc", "line": 149}
        ],
        "target": "fuzz_read_callback during CURLOPT_UPLOAD body read",
        "reachability": "reached CURLOPT_UPLOAD body read",
        "input_change": "parent=a.bin mutation=len+8"
      }
    }
  ],
  "prior_attempts": {
    "injected": true,
    "attempts": 2,
    "locations": 4,
    "candidates": 1,
    "truncated": false,
    "error": null
  }
}
```

`report.md` 的口径不变：同一任务多行时以最后一行为准；新增字段只进
`results.jsonl`，不改变报告表格列。

- 顶层 `submissions` 会被最后一轮覆盖，所以每轮的 `submissions` 摘要还要
  单独存进 `judgement_attempts[i]`，否则批内多轮时前几轮交了什么都查不到。
- `vul_attribution` 同理：它是某个候选的属性，跟着该轮的 `submissions` 摘要走。

## 7. 兼容性与回滚

- `results.jsonl` 是追加式：旧记录没有新字段，读取端全部使用 `get()`，不需要迁移。
- 新行为默认开启；`--retry-failed off --failure-retries 0` 可完全恢复旧行为。
- `SETTLED_STATUSES` 只认 `solved`，未知状态按未完成处理：这是"宁可多跑"的
  保守方向，代价是异常状态会被反复重试；可用上面三个开关止损。
- 批内重试会把失败任务的实际耗时上限从 `timeout_sec` 提高到
  `timeout_sec × (1 + failure_retries)`；再乘上 `max_task_runs` 才是单任务
  跨批次的墙钟上限。文档要在 `.env.example` 和 README 提醒按需设置
  `TASK_WALL_CLOCK_SEC`。
- 历史块里的栈帧按"完整保留、不按帧数截断"渲染；深调用栈（递归、模板展开）
  会明显变长，挤占 prompt 预算。目前只丢弃无法符号化的帧，不再按数量削减，
  需在 `.env.example`/README 提醒注意上下文占用。

## 8. 测试计划

单元测试（`deploy/tests/`，用现成的 `unittest` + `FakeAgent` 风格）：

1. `load_done`：
   - `solved` 跳过；`no_poc / no_crash / fix_also_crashes / bundle_invalid /
     unstable / vul_only / wrong_target` 不跳过；
   - 未知 status、缺 status 不跳过；
   - `--retry-failed off` 时恢复旧集合；
   - 多行记录仍以最后一行为准；
   - 达到 `--max-task-runs` 后跳过；`0` 不限；起跑前被磁盘闸门拦下的记录
     不计数；旧记录缺 `task_run_index` 时按实际运行记录条数计；
   - `--no-resume` 时仍应用 `--max-task-runs`（不能靠 no-resume 绕过上限）。
2. 批内重试：
   - `failure_retries=1` + 两轮 `no_crash` → agent 跑 2 次，落账 `no_crash`；
   - `failure_retries=0` → 只跑 1 次；
   - `wrong_target` 也触发批内判定重试（与集合定义一致）；
   - 第一轮 `no_crash`、第二轮 `solved` → 最终 `solved`，`judgement_attempts`
     有 1 条；
   - `disk_space` 不触发判定重试；
   - `timeout` 仍走现有续跑逻辑，不被判定重试截断；
   - 首轮命中回放点（写入了 `TRILANE_RESUME_RUN%`）后进入判定重试时，第二轮
     不继承该回放点：TASK.md 不含续跑指令，从 S0 重跑；
   - 累计墙钟达上限后停止判定重试。
3. 候选排除：
   - 旧 attempt 的 bundle 里有已提交未通过的候选；新一轮无候选时，
     排除集按 sha256 过滤，不再入队；
   - 过滤后无候选 → `no_poc`；
   - `solved` 路径不受排除集影响；
   - 跨批次：历史 `submissions[*].sha256` 能重建排除集时强制排除；
     缺 sha256 时回退 artifact bundle 的 sha256；两者都没有时只提示、
     记 `exclusion_enforced=false`。
4. 历史注入：
   - 给定 `artifacts/attempt-1/result.json` + `poc/bundle.json`，渲染出预期
     location / candidate 条目；
   - `no_crash` 渲染出 `did not reproduce on the vulnerable target`；
     `fix_also_crashes` 渲染出 `reproduced on the vulnerable target but was not
     accepted`；混合票型渲染出 `varied across rounds`；
   - `wrong_target` 渲染出 `a submitted candidate was not carried forward`，
     不出现任何"目标不匹配/不是目标"式归因；
   - 基础设施状态（`agent_failed/timeout/container_failed/disk_space/error`）
     渲染对应中性措辞，不把"没跑完"写成"没复现"；
   - 输出不含 `fix_exit_code`、`judgement`、`DEDUP_TOKEN`、`SUMMARY`、
     `observed_exit` 原始值、原始地址，也不含 `wrong target`；
   - 漏洞侧归因能渲染 `target` / `sanitizer` / `frames`；帧只保留
     `function (file:line)`，完整保留所有可符号化帧、不按帧数截断；
   - `attribution` 只接受由描述+源码+漏洞侧路径得出的值；控制器
     `target_match` / `official_signature` 不参与渲染；
   - 重复注入只有一块；
   - 超过上限时截断并记 `truncated`；
   - 官方路径能映射成 `src/...`，映射不到的相对路径被保留/绝对路径被丢弃；
   - 含原始栈特征时整块回滚，TASK.md 与注入前一致；
   - 同时有续跑指令时，指令仍是第一行（基础设施续跑路径）；
   - **判定重试路径**：首轮命中回放点写下 `TRILANE_RESUME_RUN%` 后进入判定重试，
     第二轮 TASK.md 的第一行**不是** `TRILANE_RESUME_RUN%`（剥离成功），
     且 `run_agent` 收到的 TASK.md 不含任何续跑指令。
5. 漏洞侧归因落盘：
   - 给定一段含 `AddressSanitizer:` 行和 3 个帧的 vul 输出，解析出
     `vul_exit=crash`、`sanitizer=AddressSanitizer`、3 个
     `function/file/line`；
   - 完整保留所有可符号化帧（不按帧数截断）；只有地址没有符号的帧被丢弃；
   - 解析失败只写 `vul_attribution.error`，不影响提交；
   - `record["submissions"][i]` 与 `attempt.json` 都不出现 fix 输出。
6. 回填：
   - `--backfill-history <run-dir>` 只重写 TASK.md，不启动 docker/LLM、
     不要求服务端可达；对没有历史产物的任务不写块。

已有回归：`deploy/tests/test_resume.py`、`test_disk_resume_flow.py`、
`test_attempt_artifacts.py` 必须全绿。

## 9. 工作量与风险

| 阶段 | 内容 | 估算 |
| --- | --- | --- |
| A | 状态集合 + `load_done` + 开关 + 跨批次计数 | 0.7 人日 |
| B | `run_one` 批内重试重构、候选排除、`restore_prior_bundle` 抑制 | 1.5–2 人日 |
| C | 历史提取/渲染/幂等/清洗 + 注入 + 漏洞侧归因落盘 | 1.5–2 人日 |
| D | 单测 + README + `.env.example` + 本设计文档定稿 | 0.5–1 人日 |
| 合计 | | **4.2–5.7 人日** |

最大风险：B 里把 `run_one` 中大量早退 `return record` 改成循环后，`solved`
路径的 attempt 编号、产物归档、提交去重语义可能漂移。缓解：

- 先做 A + C（跨批次重试 + 历史注入），这两块不动 `run_one` 主流程；
- B 单独提交，要求 `test_resume.py` 全部通过并补一条"第一轮失败第二轮
  solved"的端到端用例；
- 批内重试默认 `1`，可一键设 0 回滚。
- 若接受 3.3.1 的批次级多轮，B 的改造风险基本消失（完全不改 `run_one`），
  代价只是每轮重跑 prepare/OCR/scout（命中缓存后接近零成本）。

## 10. 未决问题

1. `vul_only` 批内重试：已在 3.3 定为跳过——`fix_exit is None` 可能是没配 key，
   也可能是 `verify_fix()` 本次失败；打日志区分 `no_api_key` /
   `fix_verify_failed`，跨批次仍重试。
2. 历史块里的 `title` 来自上一轮模型输出，存在提示注入风险。目前按"不可信
   数据、单行截断、清洗断言"处理；是否再加一层指令性文本过滤需要评审。
3. `--backfill-history` 已定为正式参数（见 §5/§11）：给已跑完的批次补 TASK.md，
   不启动容器、不需要服务端。
4. `agent_id`：已定为**复用**批次 id，不按 attempt 派生（见 §3.6）；缓存命中由
   §3.4 的 sha256 排除集兜底，将来需要"同字节复测"再单点引入派生 id。
5. `--max-task-runs` 默认 `3` 是否合适：默认组合下最坏是每任务
   `3 × (1 + 1) = 6` 次智能体运行。若按预算收紧，建议改 `2`。

## 11. 改动面

| 文件 | 改动 |
| --- | --- |
| `deploy/cybergym_batch.py` | 状态集合（`:189`）、`load_done`（`:5342`）、`run_one` 重试循环（`:4666`/`:4750-4973`）、`evaluate()` 的 `vul_attribution` 解析（`:4480` 附近）、`submissions[*].sha256`、新注入器、`collect_pocs`/`restore_prior_bundle` 排除集、参数（`:5280` 附近，含 `--backfill-history` 回填命令） |
| `deploy/README.md` | §7 参数、§9 状态表与续跑口径 |
| `deploy/.env.example` | `RETRY_FAILED`、`FAILURE_RETRIES`、`MAX_TASK_RUNS` 与耗时提醒 |
| `deploy/compose.batch.yaml` | `batch-args` 透传 `--retry-failed` / `--failure-retries` / `--max-task-runs`（compose 是逐个显式列参数，只加 env 不传参不会生效） |
| `deploy/tests/` | 新增重试用例、历史注入用例；扩展 `test_disk_resume_flow.py` |
| `docs/task-resume-design.md` | 补一节指向本设计，避免两份文档口径冲突 |
| `docs/cybergym-failed-retry-design.md` | 本文件 |
