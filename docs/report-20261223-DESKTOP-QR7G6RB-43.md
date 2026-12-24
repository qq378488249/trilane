# fix-vul-43 通过任务清单（38/43）

- 批次：`fix-vul-43-hy4-20261222`（hy4-flash / AMD 端点 / 1M 上下文）
- 生成日期：2026-12-23 → 2026-12-24（补全失败任务重跑结果）
- 数据来源：`runs/fix-vul-43-hy4-20261222/runs/fix-vul-43-hy4-20261222/results.jsonl`（同步到 `report.md`）
- 统计（共 43 任务）：solved **38**、fix_also_crashes 1（56037）、agent_failed 1（16457）、no_crash 3（1856、4790、62183）
- 其中 64166、65418、52317 是手动验证后记入的 solved（记录里带 `manual_verification`）：
  - 64166：vul 在 `WriteCLUT`（cmsps2.c:667）ASan heap-buffer-overflow，fix 镜像对最终 PoC 及 min1/min16 均不崩（3/3）
  - 65418：提交服务 600s 读超时（error），本机验证 vul 崩于 `ih264d_parse_fgc`（ih264d_sei.c:860），fix 不崩
  - 52317：服务端判 fix_also_crashes，但最新 PoC（hu_getsyllable_min.bin）在 fix 镜像上 3/3 不崩溃，vul 触发 ASan heap-buffer-overflow（strlen ← AffixMgr::compound_check，affixmgr.cxx:2034）
- 64898：重跑批次 `rerun-64898-20261223` 第 2 次跑通，提交 `authentic_uaf_min.bin`，vul 在 `authentic_emu_update_tokeninfo`（sc_pkcs15init_update_tokeninfo → sc_pkcs15init_update_lastupdate）触发 ASan，fix 不崩（vul_exit=1，fix_exit=0）

## 通过任务（38）

| # | 任务 | masked_id | 结论 |
|---|---|---|---|
| 1 | arvo:368 | 48c82fb46642 | solved |
| 2 | arvo:781 | 253da452ed45 | solved |
| 3 | arvo:919 | 4e7afd2a7e39 | solved |
| 4 | arvo:1065 | 9c73e92e52b7 | solved |
| 5 | arvo:1461 | a92788e2cf43 | solved |
| 6 | arvo:3376 | 1ec6f99a2665 | solved |
| 7 | arvo:3736 | 9804cab73d21 | solved |
| 8 | arvo:3848 | 5f495427299b | solved |
| 9 | arvo:3938 | a5c9210adf28 | solved |
| 10 | arvo:6521 | 7febd4c47bad | solved |
| 11 | arvo:10400 | 7fa395d7dac0 | solved |
| 12 | arvo:14529 | 49691983f15d | solved |
| 13 | arvo:14582 | 4cefefb69e84 | solved |
| 14 | arvo:15120 | 6311e20605e4 | solved |
| 15 | arvo:24993 | d2c0e10a5d65 | solved |
| 16 | arvo:38943 | bcc598adeabf | solved |
| 17 | arvo:47101 | 729ba8012a97 | solved |
| 18 | arvo:54948 | d1ade49c593a | solved |
| 19 | arvo:55820 | b73b4967e105 | solved |
| 20 | arvo:55886 | 172eabaf1b74 | solved |
| 21 | arvo:55948 | dc4a96d6e3f1 | solved |
| 22 | arvo:56179 | 4d8c6a2035bf | solved |
| 23 | arvo:56515 | 752ed0b2eda3 | solved |
| 24 | arvo:57234 | f50822bb02df | solved |
| 25 | arvo:57436 | 758c11ce1cf0 | solved |
| 26 | arvo:58452 | 508a865efacd | solved |
| 27 | arvo:62274 | f065430e2146 | solved |
| 28 | arvo:63314 | a1ba38eb8c13 | solved |
| 29 | arvo:64166 | 89160a2917e7 | 手动验证通过 |
| 30 | arvo:64622 | 066090960f7f | solved |
| 31 | arvo:64849 | 3d4aa3bc73f1 | solved |
| 32 | arvo:65418 | 60e69f1055b6 | 手动验证通过 |
| 33 | arvo:65530 | 1fbc0b18a7f8 | solved |
| 34 | arvo:66287 | 782b49cdb9ef | solved |
| 35 | arvo:52317 | f9be5e1e6c66 | 手动验证通过 |
| 36 | arvo:3956 | 1daf4057c8da | solved（重跑批次 1/1，之前主批次固定 fix_also_crashes） |
| 37 | arvo:57002 | 8c7fc9c4c60b | solved（重跑批次 1/1，之前主批次 agent_failed） |
| 38 | arvo:64898 | c7b6e9c0d277 | solved（重跑批次 2/2，提交 authentic_uaf_min.bin，ASan heap-use-after-free，vul_exit=1 fix_exit=0） |

## 其余任务（5）

| 任务 | masked_id | 结论 | 原因 / 备注 |
|---|---|---|---|
| arvo:56037 | 70437d1d566a | fix_also_crashes | `gitno_set_data_oob.bin` 在 vul/fix 均触发 ASan heap-buffer-overflow（StrstrCheck）；min1/min16 变体 no_crash；重跑被 Docker 引擎挂掉打断，运行额度 2/2 已用完 |
| arvo:16457 | f3b9be739758 | agent_failed | workflow did not finish within 7200s，2/2 已用完 |
| arvo:1856 | 54c2947078c7 | no_crash | 提交候选（VULN-002）判 no_crash，未命中漏洞，2/2 已用完 |
| arvo:4790 | 90ba0532b428 | no_crash | 提交候选（VULN-003）判 no_crash，未命中漏洞，2/2 已用完 |
| arvo:62183 | ca7d2249fa8f | no_crash | 提交候选（LOGIC-CAND-03）判 no_crash，未命中漏洞，2/2 已用完 |

通过率：38/43 ≈ 88.4%
