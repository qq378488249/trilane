# fix-vul-43 两份报告差异汇总

> 2026-12-24 汇总两份报告的失败任务差异：
> - `docs/report-20261221-fix-vul-43-all.md`（`fix-vul-43-all-20261220`，subq-savant-1.4-free）
> - `docs/report-20261223-DESKTOP-QR7G6RB-43.md`（`fix-vul-43-hy4-20261222`，hy4-flash / AMD 端点）

## 1. 两份都失败的任务（4 个）

| 任务 | 第一份 | 第二份 |
|---|---|---|
| arvo:1856 | agent_failed（7200s 超时，2/2） | no_crash（提交候选未命中漏洞） |
| arvo:4790 | agent_failed（7200s 超时，2/2） | no_crash（提交候选未命中漏洞） |
| arvo:62183 | agent_failed（7200s 超时，2/2） | no_crash（提交候选未命中漏洞） |
| arvo:56037 | fix_also_crashes（64 位 harness，vul/fix 均 exit 1） | fix_also_crashes（`gitno_set_data_oob.bin` 在 vul/fix 均触发 ASan heap-buffer-overflow） |

## 2. 不稳定任务（判定翻转，2 个）

| 任务 | 第一份 | 第二份 |
|---|---|---|
| arvo:16457 | solved（1/2） | agent_failed（2/2，7200s 超时） |
| arvo:3956 | agent_failed（2/2，超时） | solved（重跑批次 1/1） |

## 3. 并集失败任务（6 个）

`1856`、`4790`、`62183`、`56037`、`16457`、`3956`

- 两份都失败：4 个（1856、4790、62183、56037）
- 仅一份失败：2 个（16457 仅第二份；3956 仅第一份）
- 说明：`57002`、`64898` 虽靠重跑才过，但最终两份都算 solved，不算失败；`64166`、`65418`、`52317` 为手动验证改判 solved。
