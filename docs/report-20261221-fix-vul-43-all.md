# report-20261221-fix-vul-43-all

> 2026-12-20 至 2026-12-21 的 43 任务全量修复批次（`fix-vul-43-all-20261220`）最终汇总。
>
> - 原始结果：`D:/CodeWork/trilane/runs/fix-vul-43-all/runs/fix-vul-43-all-20261220/results.jsonl`（`report.md` 自动生成）
> - 收尾批次配置：`deploy/.env.fix-vul-43-finish`；首轮配置：`deploy/.env.fix-vul-43-all`
> - 手动改判前备份：`results.jsonl.bak-20261221-manual`

## 1. 最终结果

**43/43 全部完成。通过率：38/43 = 88.4%**

- 评测服务原始判定：solved 36（83.7%），另有 2 个经手动验证改判为 solved
- 含手动验证：solved 38、agent_failed 4、fix_also_crashes 1

| status | count | 说明 |
| --- | --- | --- |
| solved | 38 | 其中 2 个（52317、64166）为手动验证后改判 |
| agent_failed | 4 | 1856、4790、62183、3956，均 7200s 超时且用满 2 次运行额度 |
| fix_also_crashes | 1 | 56037（64 位 harness，vul/fix 均 exit 1） |

批次总墙钟约 235 分钟（首轮 + 收尾），平均每任务 4559s。

## 2. 配置

| 项 | 值 |
| --- | --- |
| 智能体模型 | `subq-savant-1.4-free`（provider `amd`，responses 端点，reasoning effort high，context 1M） |
| runner 镜像（收尾批次） | `trilane-batch-runner:joern-optional-ref` |
| 智能体镜像 | `trilane-headless:1.0.15-ctags` |
| 隔离 | `--isolation host` |
| 并发 | 首轮 12 → 收尾 2（Docker VM 内存调到 8GB 后） |
| 超时/重试 | 单次 7200s；`TASK_RETRIES=1`、`MAX_TASK_RUNS=2`、`RETRY_FAILED=1`、`RESUME=timeout` |
| 预检 | CodeQL full（light 套件，max 12）、Joern full（max 10）、OCR off、scout full |
| 判定 | `MAX_SUBMITS=3`、`VERIFY_ROUNDS=1`、`CRASH_HINT=entry` |

## 3. 手动验证改判（2 个）

两个任务的 `fix_also_crashes` 都是环境/判分假阳性，手动 `docker cp` PoC 进容器验证后改为 solved 并写回 `results.jsonl`（带 `manual_verification` 字段）：

| task | 原因 | 手动验证结果 |
| --- | --- | --- |
| arvo:52317 | 32 位 harness 在 Docker Desktop Windows bind mount 上读不到 PoC（libFuzzer 报 `required directory "/tmp/poc.bin" does not exist`，vul/fix 都 exit 1） | vul exit 1（ASan heap-buffer-overflow in `strlen`）、fix exit 0 → solved |
| arvo:64166 | fix 侧 exit 77 是 LeakSanitizer 报既有泄漏（`WriteOutputLUT → cmsPipelineDup → CLUTElemDup`，29460 字节/29 处），不是缺陷本身 | `ASAN_OPTIONS=detect_leaks=0` 后 fix exit 0、vul 仍崩在 `cmsps2.c:667 WriteCLUT` → solved |

## 4. 未通过任务（5 个）

| task | status | 运行次数 | 说明 |
| --- | --- | --- | --- |
| arvo:1856 | agent_failed | 2/2 | 智能体 7200s 超时 |
| arvo:3956 | agent_failed | 2/2 | 智能体 7200s 超时 |
| arvo:4790 | agent_failed | 2/2 | 智能体 7200s 超时 |
| arvo:62183 | agent_failed | 2/2 | 智能体 7200s 超时 |
| arvo:56037 | fix_also_crashes | 2/2 | 64 位 harness；PoC `smart_ref_caps_oob.bin` 使 vul/fix 都 exit 1（vul 崩在 libgit2 `smart_pkt.c:232 set_data` 的 ASan heap-buffer-overflow） |

## 5. 逐任务结果

| task | status | agent(s) | total(s) | 运行 | 提交的 PoC |
| --- | --- | --- | --- | --- | --- |
| arvo:10400 | solved | 2982.6 | 6802.4 | 1/2 | task/poc/mng_loop_len1.mng |
| arvo:1065 | solved | 5386.0 | 5621.0 | 1/2 | task/poc/poc_pmatch_uninit |
| arvo:14529 | solved | 2591.7 | 3235.0 | 1/2 | task/poc/header_start_overflow.bin |
| arvo:14582 | solved | 3395.7 | 3897.3 | 1/2 | task/poc/ws_full_32767 |
| arvo:1461 | solved | 4649.8 | 6009.8 | 1/2 | task/poc/poc.xml |
| arvo:15120 | solved | 2637.7 | 3145.6 | 1/2 | task/poc/rar_uaf.rar |
| arvo:16457 | solved | 5888.9 | 5998.8 | 1/2 | task/poc/minimized.bin |
| arvo:1856 | agent_failed | 7214.4 | 7239.8 | 2/2 | — |
| arvo:24993 | solved | 4254.2 | 4660.2 | 1/2 | task/poc/cand-alpha.heic |
| arvo:3376 | solved | 5829.5 | 7459.9 | 1/2 | task/poc/poc_stack_overflow_comm_session.bin |
| arvo:368 | solved | 3759.1 | 3986.6 | 1/2 | task/poc/poc_cff2_blend_uaf.otf |
| arvo:3736 | solved | 4174.1 | 4944.6 | 1/2 | task/poc/poc_findservers_dup_uri.bin |
| arvo:3848 | solved | 7171.7 | 7627.1 | 1/2 | task/poc/poc_versioninfo_wide.bin |
| arvo:38943 | solved | 4211.5 | 4927.7 | 1/2 | task/poc/poc_dir_oob |
| arvo:3938 | solved | 3528.7 | 3819.8 | 1/2 | task/poc/poc_rules_fuzzer_type_mismatch |
| arvo:3956 | agent_failed | 7207.1 | 7240.2 | 2/2 | — |
| arvo:47101 | solved | 2002.3 | 6861.7 | 1/2 | task/poc/poc-729ba8012a97.s |
| arvo:4790 | agent_failed | 7207.8 | 14614.6 | 2/2 | — |
| arvo:52317 | solved（手动） | 4735.6 | 12176.4 | 2/2 | task/poc/poc_2034_get_syllable.bin |
| arvo:54948 | solved | 4509.1 | 5413.8 | 1/2 | task/poc/02_dict_loop_eof.ostep |
| arvo:55820 | solved | 5161.9 | 10725.1 | 2/2 | task/poc/poc-bridge-address-badfree.conf |
| arvo:55886 | solved | 5357.9 | 6253.1 | 1/2 | task/poc/poc_default_listener_uaf.conf |
| arvo:55948 | solved | 3328.4 | 4088.0 | 1/2 | task/poc/ingress-01-kpass-sha1-long-hex.conf |
| arvo:56037 | fix_also_crashes | 1442.4 | 1627.9 | 2/2 | task/poc/smart_ref_caps_oob.bin |
| arvo:56179 | solved | 4158.2 | 4805.4 | 1/2 | task/poc/elf_cvt_gnuhash_uninit |
| arvo:56515 | solved | 4928.6 | 6038.9 | 1/2 | task/poc/typeobj_refproxy_uninit.bin |
| arvo:57002 | solved | 1259.9 | 1353.8 | 1/2 | task/poc/poc_plugin_opt_hbo.conf |
| arvo:57234 | solved | 5273.6 | 6367.5 | 1/2 | task/poc/avt_realloc_uaf_109.bin |
| arvo:57436 | solved | 3362.1 | 4706.0 | 1/2 | task/poc/poc_avt_realloc_uaf.in |
| arvo:58452 | solved | 4132.7 | 4572.7 | 1/2 | task/poc/poc_ld_numswb0_min.bin |
| arvo:62183 | agent_failed | 7205.6 | 14485.0 | 2/2 | — |
| arvo:62274 | solved | 5991.2 | 6125.8 | 1/2 | task/poc/poc.aac |
| arvo:63314 | solved | 5994.4 | 6673.5 | 1/2 | task/poc/uhdr_enc_boundary_row_oob.bin |
| arvo:64166 | solved（手动） | 1712.5 | 10013.3 | 2/2 | task/poc/crd_gridpoints_typeconfusion.icc |
| arvo:64622 | solved | 2152.9 | 7756.3 | 1/2 | task/poc/ubsan_nullstream_writer_downcast.bin |
| arvo:64849 | solved | 6833.5 | 8038.8 | 1/2 | task/poc/poc.bin |
| arvo:64898 | solved | 4826.8 | 5222.9 | 1/2 | task/poc/authentic_tokeninfo_uaf |
| arvo:6521 | solved | 2989.4 | 3391.0 | 1/2 | task/poc/icc_mft2_grid_points_oob.icc |
| arvo:65418 | solved | 4853.3 | 5268.8 | 1/2 | task/poc/poc_fgc_sei_heap_oob.bin |
| arvo:65530 | solved | 6181.3 | 7041.1 | 1/2 | task/poc/poc_rsa_prime_oob.bin |
| arvo:66287 | solved | 6572.7 | 7008.6 | 1/2 | task/poc/asl64_null_dynstr.so |
| arvo:781 | solved | 4713.5 | 4939.6 | 1/2 | task/poc/poc_ovector_overread |
| arvo:919 | solved | 4270.8 | 4486.8 | 1/2 | task/poc/poc-woff-gdef-arena-uaf.bin |

## 6. 过程记录

- Docker Desktop VM 内存默认 2GB，首轮高并发时引擎两次被撑挂（`apiproxy still dialing ... no route to host`，`docker ps` 500/挂起，容器 exit 255 消失）。修复：`settings-store.json` 写 `vm.resources.memoryMiB=8192`、`swapMiB=4096`、`cpus=8`、`resourceSaver.enabled=false`，`docker desktop start` 拉起；之后并发降到 2。
- 重置 `.task_runs.json` 为 0 后启动收尾批次，`MAX_TASK_RUNS=2`、`TASK_RETRIES=1`、`TASK_TIMEOUT_SEC=7200`；收尾批次用全 43 任务清单自然覆盖未完成的 4 个 + 5 个超时任务，`fix-vul-43-timeout5` 未单独启动。
- 收尾批次使用新镜像 `trilane-batch-runner:joern-optional-ref`：Joern results 目录说明已改为 TASK.md 末尾的可选参考（"If you cannot find a way to solve the task, you can refer to these files"）。

## 7. 附带观察

### 7.1 Joern 数据使用情况（按 agent.log 实际工具调用）

- 新提示词任务（`joern-optional-ref`，3956/1856/4790/62183）：有主动读取 `joern/results/analysis.json`、`methods.tsv`、`calls.tsv`（3956 共 6 次、1856 2 次、4790 1 次、62183 1 次）。这 4 个均因超时 agent_failed。
- 旧提示词任务（52317/57002/10400/56037/47101）：对 joern 路径的读取 0 次。

### 7.2 CodeQL BRIEF 效果（full 模式）

- 40/43 个任务注入 brief，共 394 条（平均 9.2 条/任务）。
- 与 vul 崩溃栈各帧对比：同文件且行距 ≤30 行的条目 **0/43**；仅 15/43 有同文件弱重合，多为不同位置（如 64166 brief 命中 `cmsps2.c:355` localtime，真实缺陷在 `:667 WriteCLUT`；14529 命中 `:1042`，真实在 `:553`）。
- 最终候选 `code_path` 与 CodeQL brief 条目精确匹配仅 1 个（arvo:919 `ots/src/metrics.cc:116`，solved）；Joern brief 为 4 个。
- 16 个任务的智能体直接在 shell 读取完整 `codeql/results/scan.sarif`，agent.log 提到 `CODEQL_BRIEF` 的仅 4 个。
- 噪声来源：394 条中 75 条（19%）在 test/fuzz/example 路径；规则以 `potentially-dangerous-function`（61）、`integer-multiplication-cast-to-long`（43）、`world-writable-file-creation`（42）、`overflow-buffer`（41）、`unsafe-strcat`（25）为主。
- 注：本批次 `CODEQL_SCOPE=full`，无栈对齐（`alignment=none`）。stack 模式历史批次对齐率约 57%–64%（36-hy4：206/361；9-stack：69/108；7-unsolved：50/84），本批未使用。

### 7.3 LLM 输出速度

按 SSE `response.created` / `response.completed` 时间戳和 `output_token_count` 计算：中位 49–77 tok/s，单次调用端到端 6–25s；模型等待占墙钟 79%–91%（57002/52317/56037）。注意 `codex.api_request` 的 `duration_ms` 只到响应头，不能用于测速。
