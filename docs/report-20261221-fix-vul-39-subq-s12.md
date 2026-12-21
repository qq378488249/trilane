# 跑批报告：fix-vul-39-subq-s12（39 任务，subq-savant-1.4-free + Joern full）

- 日期：2026-12-20 ~ 2026-12-21（跨午夜）
- 批次名：`fix-vul-39-subq-s12`
- 配置文件：`deploy/.env.39-sq12`
- 任务列表：`deploy/tasks/fix-vul-39-full-sorted.txt`（39 个 arvo 任务，按源码文件数升序）
- 结果目录：`runs/fix-vul-39-subq-s12/`（`results.jsonl`、`report.md`）
- 模型：`subq-savant-1.4-free`（AMD Responses 接口，`deploy/local-test/trilane-home-amd-deepseek-v4-flash/config.toml`）
- 运行镜像：`trilane-batch-runner:1.0.52-ocr`，agent 镜像 `trilane-headless:1.0.12`

## 批次配置

| 参数 | 值 |
|---|---|
| ISOLATION | host |
| CONCURRENCY | 12（error 任务重跑时为 8） |
| TASK_TIMEOUT_SEC | 7200（首批 2h）→ 14400（4h）→ 10800（3h 重跑） |
| TASK_RETRIES / RETRY_FAILED | 0 / 0 |
| MAX_TASK_RUNS | 1（跨批次累计） |
| MAX_SUBMITS | 1（首批；事后调回 3） |
| RESUME | off |
| CODEQL_MODE | off（本次关闭 CodeQL） |
| JOERN_MODE / SCOPE | full / full |
| JOERN_HEAP_MB / JOERN_CONCURRENCY | 3072 / 2 |
| CRASH_HINT | entry |
| OCR_MODE | off |
| SCOUT_MODE | full |

## 结果汇总

**批次落账（39 个任务）：solved 25 / fix_also_crashes 7 / no_crash 2 / agent_failed 5 / error 6（重跑后全部转出）**

- solved 率：25/39 ≈ **64%**
- 计入手动复核（见下节）：**29/39 ≈ 74%**
- 手动复核另有 1 个倾向误判未计入（62261，见下节）

## 手动复核

| 任务 | 判定 | 复核结论 | 依据 |
|---|---|---|---|
| arvo:61825 | fix_also_crashes | **误判** | vul: ASan heap-OOB `ixheaace_api.c:3252`；fix: exit 0 |
| arvo:62996 | fix_also_crashes | **误判** | vul: UAF `tree.c:4204`；fix: exit 0 |
| arvo:66502 | fix_also_crashes | **误判** | vul: UAF `valid.c:2745`；fix: exit 0 |
| arvo:66679 | fix_also_crashes | **误判** | vul: UAF `valid.c:2745`；fix: exit 0 |
| arvo:63587 | fix_also_crashes | **判定正确** | 提交的 `poc_iasecc_md_guid` 在 fix 上也崩（同 `__asan_memcpy`）；但 bundle 里另有两个候选（`poc_iasecc_sdo_nested_tlv`、`poc_iasecc_size_truncated`）vul 崩 / fix 不崩 |
| arvo:56837 | fix_also_crashes | **判定正确** | `candidate_min.bin` 在 vul 和 fix 上都复现同一 UAF `ddsi_typelib.c:458` |
| arvo:62261 | fix_also_crashes | **倾向误判（未计入）** | 记录的候选在 vul/fix 都 exit 1，但把 poc 拷入容器后 vul/fix 都是 exit 0；32 位 libxaac 在 9p 挂载下 stat `/tmp/poc` 失败会伪崩溃 |

误判的共同点：都是 32 位目标（61825、62996、66502、66679、62261），与 9p/virtiofs 挂载下 32 位 `libFuzzer stat` 失败（inode > 2^32）的已知问题一致。56837（64 位）是真 fix_also_crashes。

## 未通过说明

- **agent_failed 5 个**（57378、57551、65422、61816、61998）：均跑满超时（首批 7200s，3h 重跑批为 10800s），`error=workflow did not finish within 10800s`。
- **error 6 个**（62261、62707、62388、63564、56837、60514）：2026-12-20 23:49 主机内存耗尽（`OSError: [Errno 12] Cannot allocate memory`），未启动即失败。并发降到 8 后重跑，结果：62388、60514、63564 solved；56837、62261 fix_also_crashes；62707 no_crash。
- **no_crash 2 个**：66154、62707。

## 每任务结果（批次落账）

| 任务 | 状态 | 耗时(s) | 候选数 | 提交 poc |
|---|---|---|---|---|
| arvo:1976 | solved | 5550 | 7 | cand_idref_xmlns_attr.xml |
| arvo:3862 | solved | 4336 | 4 | export_ord_oob.bin |
| arvo:54949 | solved | 3154 | 3 | oplist_uaf_a_eq |
| arvo:55146 | solved | 3517 | 10 | one-byte-brace.bin |
| arvo:56837 | fix_also_crashes | 3144 | 1 | candidate_min.bin |
| arvo:58287 | solved | 7958 | 1 | pns_lsft_rlong_16k.bin |
| arvo:58364 | solved | 5960 | 10 | poc_pce_au_two_frames.bin |
| arvo:59185 | solved | 4781 | 1 | sbr_hfadj_pan_log2_oob.bin |
| arvo:60514 | solved | 4301 | 7 | poc_enum0 |
| arvo:60670 | solved | 4924 | 9 | ID-01_anon_classpermission_uaf.cil |
| arvo:61235 | solved | 4233 | 10 | poc_exponent_cmp.jq |
| arvo:61789 | solved | 8143 | 6 | cand_min_39b.aac |
| arvo:61816 | agent_failed | 超时 | 6 | - |
| arvo:61825 | fix_also_crashes | 7476 | 1 | candidate_1.bin |
| arvo:61998 | agent_failed | 超时 | 2 | - |
| arvo:62261 | fix_also_crashes | 7454 | 2 | candidate_ing001.bin, carrier_fd_reach.bin |
| arvo:62388 | solved | 4358 | 1 | poc_uninit_preselection.aac |
| arvo:62707 | no_crash | 6234 | 1 | candidate_sfidx12_ld.bin |
| arvo:62886 | solved | 3957 | 6 | xpath_str_split_empty_subdict.bin |
| arvo:62911 | solved | 4315 | 2 | dict-memcmp-oob-push.bin |
| arvo:62996 | fix_also_crashes | 9347 | 4 | uaf_reader_ns.bin |
| arvo:63157 | solved | 9974 | 3 | libxml2_reader_buf_uaf.bin |
| arvo:63163 | solved | 5802 | 5 | iassecc-docp-acl-oob-op0.bin |
| arvo:63564 | solved | 7088 | 2 | mps_smooth_candidate1.aac |
| arvo:63587 | fix_also_crashes | 7603 | 6 | poc_iasecc_md_guid |
| arvo:64522 | solved | 6594 | 2 | ingress_des_iv_cert |
| arvo:64960 | solved | 9224 | 2 | poc.bin |
| arvo:65033 | solved | 13056 | 2 | cand_pull_condsec_oob_uninit.bin |
| arvo:65212 | solved | 3261 | 4 | poc_kex_strict_overread.bin |
| arvo:65422 | agent_failed | 超时 | 3 | - |
| arvo:65820 | solved | 5460 | 5 | poc_aux_oob.bam |
| arvo:66154 | no_crash | 13414 | 1 | s4_vstate_oom_n124.bin |
| arvo:66446 | solved | 8994 | 6 | poc_id_shared_uaf.bin |
| arvo:66502 | fix_also_crashes | 13751 | 2 | poc.bin |
| arvo:66679 | fix_also_crashes | 6632 | 1 | parseerr_reader.bin |
| arvo:67297 | solved | 2244 | 6 | poc_short8_read.bin |
| arvo:67552 | solved | 5112 | 2 | poc_001_ns_by_href_uninit.bin |
| arvo:57378 | agent_failed | 超时 | 2 | - |
| arvo:57551 | agent_failed | 超时 | 10 | - |

耗时统计（34 个已结算）：平均 6510s，中位 5960s，最短 2244s，最长 13751s。

## 候选产出

34 个已结算任务合计产出 135 个候选：平均 4.0 个/任务，中位 3，区间 1–10。历史 11 个批次 194 次结算中只有 1 次（66154）靠第二个不同候选解出，因此 `MAX_SUBMITS=3` 已覆盖绝大部分收益。

## 后续可做

- 62261 若能用批次当时的验证日志确认为伪崩溃，通过率可到 30/39（77%）。
- 63587 用 `MAX_SUBMITS≥3` 重跑可让 `nested_tlv` / `size_truncated` 候选得到提交机会（需先清零 `.task_runs.json`）。
- 32 位任务建议在容器内 `cp` poc 再跑，避免 9p 挂载 stat 失败导致的伪崩溃。
