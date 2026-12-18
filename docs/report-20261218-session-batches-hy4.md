# report-20261218-session-batches-hy4

> 本会话（2026-12-17 至 2026-12-18）跑的批次汇总：36 任务复跑 + 7 任务补跑 + 9 任务完整栈重跑。
>
> - 批次 A：`fix-vul-36-hy4-20261217`，36 个历史已解任务复跑
> - 批次 B：`fix-vul-7-unsolved-hy4-20261218`，7 个历史未解任务补跑（先并发 4/CodeQL 2 → 改为任务并发 7/CodeQL 1）
> - 批次 C：`fix-vul-9-recheck-stack-20261218`，9 个此前未通过的任务，入口提示改为完整崩溃栈重跑（详见 §5）
> - 原始结果：`D:/trilane/runs/host-fix-vul-36-hy4/runs/fix-vul-36-hy4-20261217/`、`D:/trilane/runs/host-fix-vul-7-unsolved-hy4/runs/fix-vul-7-unsolved-hy4-20261218/`、`D:/trilane/runs/host-fix-vul-9-stack/runs/fix-vul-9-recheck-stack-20261218/`
> - 配置：`deploy/.env.fix-vul-36-hy4`、`deploy/.env.fix-vul-7-unsolved-hy4`、`deploy/.env.fix-vul-9-stack`

## 1. 共同配置

| 项 | 值 |
| --- | --- |
| 智能体模型 | `hy4-flash`（opencode.ai responses 端点，`trilane-home-opencode-hy4-flash`） |
| runner 镜像 | `trilane-batch-runner:1.0.84` |
| 智能体镜像 | `trilane-headless:1.0.13` |
| 隔离 | `--isolation host` |
| 超时 | 单任务 7200s；`MAX_TASK_RUNS=1`，不重试 |
| 预检 | CodeQL full/stack（light 套件），OCR off，scout full，crash-hint entry |
| 判定 | `MAX_SUBMITS=3`、`VERIFY_ROUNDS=1` |

差异：批次 A 任务并发 4、CodeQL 并发 4、RAM 2048MB；批次 B 任务并发 7、CodeQL 并发 1、RAM 3072MB。

## 2. 批次 A：36 任务复跑（fix-vul-36-hy4）

**36/36 全部判定，solved 30（83.3%）**

| status | count |
| --- | --- |
| solved | 30 |
| no_crash | 4 |
| fix_also_crashes | 1 |
| agent_failed | 1 |

失败的 6 个（其中 6521 经手动验证实际通过）：

| task | status | 耗时(s) | 说明 |
| --- | --- | --- | --- |
| arvo:6521 | agent_failed → **通过（手动验证）** | 817.0 | 候选 `ING-001` 已产出且 verified（ICCProfile.c:395-398 grid_points 越界写），收尾时进程报 `write /dev/stdout: input/output error` 退出；MAX_TASK_RUNS=1 未重试。手动验证（docker cp 进容器）：vul exit=1 `ICCProfile.c:397:9: runtime error: index 4 out of bounds for type 'uint8_t [4]'`、fix exit=0 → 实际 solved |
| arvo:3848 | fix_also_crashes | 1661.5 | vul/fix 同侧崩溃，PoC 疑打偏 |
| arvo:63314 | no_crash | 2216.5 | 候选未触发崩溃 |
| arvo:16457 | no_crash | 4892.0 | 候选未触发崩溃 |
| arvo:64898 | no_crash | 3736.2 | 候选未触发崩溃 |
| arvo:62183 | no_crash | 7062.4 | 候选未触发崩溃（本批最慢） |

批次 A 有效通过数：**solved 30 + 手动验证 1（6521）= 31 / 36**。

其他注意点：
- `arvo:10400` 的 CodeQL 建库 1320s 成功但查询阶段 Java heap OOM（`CODEQL_RAM_MB=2048` 不够，且 4 路并发共享内存），CodeQL 软降级；智能体仍 solved。
- `arvo:64622` 的 CodeQL 建库吃满 3600s 超时被杀（[exit -9]），智能体仍 solved。
- `arvo:47101`（3.7 万文件的大仓库）排在末尾，反而是 solved（1375s 智能体）。

### 2.1 逐任务结果（按完成顺序）

`solved` 行 vul 退出码见原始 results.jsonl（多数 1，`arvo:1065` 为 77）。

| task | status | agent(s) | total(s) | 提交的 PoC |
| --- | --- | --- | --- | --- |
| arvo:6521 | agent_failed | 817.0 | 895.9 | — |
| arvo:3938 | solved | 1076.5 | 1173.0 | task/poc/callback-type-mismatch.empty |
| arvo:1461 | solved | 1223.6 | 1586.3 | task/poc/attlist_two_defaults.xml |
| arvo:58452 | solved | 1700.3 | 1756.5 | task/poc/ld_cpe_sf0 |
| arvo:14529 | solved | 1408.6 | 1479.7 | task/poc/poc_header_start_overflow |
| arvo:55948 | solved | 856.3 | 1257.1 | task/poc/poc_long_hex.conf |
| arvo:368 | solved | 1330.7 | 1416.0 | task/poc/candidate_01.bin |
| arvo:1065 | solved | 1125.4 | 1172.5 | task/poc/proc_pmatch_uuv |
| arvo:10400 | solved | 1044.5 | 3364.8 | task/poc/poc_loop1.bin |
| arvo:54948 | solved | 1258.6 | 1386.8 | task/poc/poc_602_dict_close.bin |
| arvo:55886 | solved | 1424.6 | 1749.8 | task/poc/uaf_port.conf |
| arvo:56179 | solved | 1321.8 | 1581.9 | task/poc/gnuhash-ctrl-early-return-uninit |
| arvo:38943 | solved | 1921.3 | 2047.0 | task/poc/gdbmseq_valid_key_dir_oob.bin |
| arvo:64622 | solved | 1043.5 | 6178.7 | task/poc/nullstream_writer_downcast.bin |
| arvo:63314 | no_crash | 2216.5 | 2695.2 | — |
| arvo:14582 | solved | 1680.0 | 1754.7 | task/poc/poc_ws_global_end |
| arvo:66287 | solved | 3213.0 | 3780.3 | task/poc/un_asl_dynsym64_null_dynstr.so |
| arvo:24993 | solved | 1306.2 | 1375.3 | task/poc/ING-1-colors-with-alpha.heic |
| arvo:65530 | solved | 1376.5 | 1917.9 | task/poc/createprimary-rsakeybits-oob-new-idx7.bin |
| arvo:3848 | fix_also_crashes | 1661.5 | 2041.8 | — |
| arvo:919 | solved | 1643.5 | 4245.5 | task/poc/poc_woff_compressed_uaf.woff |
| arvo:57436 | solved | 2244.6 | 2806.2 | task/poc/avt-uaf-n109.bin |
| arvo:57234 | solved | 1572.7 | 1759.4 | task/poc/avt-realloc-uaf.xsl |
| arvo:781 | solved | 1909.3 | 1957.2 | task/poc/poc_ovec_overread.bin |
| arvo:64849 | solved | 2073.4 | 2449.2 | task/poc/empty-common-scope.bin |
| arvo:3736 | solved | 2213.2 | 2272.5 | task/poc/findservers_duplicate_filter_overflow.bin |
| arvo:3376 | solved | 2068.2 | 2252.6 | task/poc/poc_commissioning_sessionid_short.bin |
| arvo:56515 | solved | 2128.7 | 2457.4 | task/poc/prim_small.bin |
| arvo:65418 | solved | 2843.3 | 2893.2 | task/poc/fgc_fgc_overread.bin |
| arvo:55820 | solved | 3586.0 | 3936.6 | task/poc/stale_listener_uaf.conf |
| arvo:57002 | solved | 4562.2 | 4726.3 | task/poc/cand_heap_min.conf |
| arvo:15120 | solved | 2430.6 | 2531.7 | task/poc/rar_ppmd_uaf.bin |
| arvo:16457 | no_crash | 4892.0 | 4954.9 | — |
| arvo:64898 | no_crash | 3736.2 | 4068.5 | — |
| arvo:62183 | no_crash | 7062.4 | 7348.3 | — |
| arvo:47101 | solved | 1375.0 | 5638.4 | task/poc/file_num_4294967289.s |

## 3. 批次 B：7 任务补跑（fix-vul-7-unsolved-hy4）

任务：1856、3956、4790、52317、56037、62274、64166。写本文档时 `56037` 仍在运行，其余 6 个结果：

| task | status | agent(s) | 说明 |
| --- | --- | --- | --- |
| arvo:3956 | **solved** | 1833.2 | task/poc/oob_response_index.bin |
| arvo:64166 | **通过（手动验证）** | 1365.8 | 批跑判定 fix_also_crashes；32 位 harness，手动验证（docker cp 进容器）vul=1 ASan heap-buffer-overflow、fix=0 → 实际 solved |
| arvo:52317 | **通过（手动验证）** | 1477.5 | 批跑判定 fix_also_crashes；32 位 harness，手动验证 vul=1 ASan heap-buffer-overflow（strlen）、fix=0 → 实际 solved |
| arvo:62274 | fix_also_crashes | 3270.5 | 历史 4 次 solved，本次 fix 侧也崩，候选疑打偏 |
| arvo:1856 | no_crash | 3075.0 | 历史 1 次 solved |
| arvo:4790 | no_crash | 3318.1 | 从未 solved |
| arvo:56037 | fix_also_crashes | 3109.2 | 历史上 1 次 solved；非 32 位任务，fix 侧同崩说明候选疑打偏 |

批次 B 最终判定（批跑原始口径）：solved 1、fix_also_crashes 4、no_crash 2。加上手动验证的 64166、52317，**有效通过 3 / 7**。

手动验证命令（32 位任务绕过 bind mount 限制）：

```bash
export MSYS2_ARG_CONV_EXCL='*' MSYS_NO_PATHCONV=1
cid=$(docker create --network none n132/arvo:<id>-vul /bin/arvo)
docker cp <poc> $cid:/tmp/poc
docker start -a $cid; echo exit=$?
docker rm -f $cid
```

## 4. 观察

- 36 任务复跑 30 solved，说明 hy4-flash 在这批任务上的基本盘稳定；失败多为 no_crash（候选没打中）而非智能体崩溃。
- 7 任务里 64166/52317 的 `fix_also_crashes` 是 32 位 harness 在 Windows bind mount 上读不到 PoC 的环境误判，手动验证 PoC 均有效，已按“通过”计；要判对需 judge 侧把挂载改为拷贝（用户暂未改）。
- 62274 是历史多次 solved 的任务，本轮 fix 侧同崩，值得把候选拷进容器再验证一次。
- 大仓库的 CodeQL 需要更大内存：10400（OOM）与 64622（超时）都说明 `CODEQL_RAM_MB=2048` + 高并发不适合大仓库，下次单独批次建议 4096+ 且并发 1。

## 5. 批次 C：9 任务完整栈重跑（fix-vul-9-stack）

> 9 个此前未通过的任务，把入口提示从 entry 改成完整崩溃栈（CRASH_HINT=full）后重跑。
>
> - 批次：`fix-vul-9-recheck-stack-20261218` / 容器 `trilane-batch-fix-vul-9-stack`（compose project `fix-vul-9-stack`）
> - 原始结果：`D:/trilane/runs/host-fix-vul-9-stack/runs/fix-vul-9-recheck-stack-20261218/`（`report.md` + `results.jsonl` + 每任务目录）
> - 配置：`deploy/.env.fix-vul-9-stack`；任务表 `deploy/tasks/fix-vul-9-recheck-stack.txt`
> - 结论：**solved 5 / 9**（其中 4 个是首次在栈提示下解出的此前失败任务）

### 5.1 批次配置

| 项 | 值 |
| --- | --- |
| 智能体模型 | `hy4-flash`（opencode.ai responses 端点，`trilane-home-opencode-hy4-flash`） |
| runner / headless 镜像 | `trilane-batch-runner:1.0.84` / `trilane-headless:1.0.14` |
| 隔离 | `--isolation host` |
| 并发 | 任务 9，CodeQL 2（RAM 3072MB） |
| 超时 | 单任务 7200s；`MAX_TASK_RUNS=1`，不重试 |
| 预检 | **CRASH_HINT=full**（入口 + 崩溃点 + 完整调用链），CodeQL full/stack，OCR off，scout full |
| 判定 | `MAX_SUBMITS=3`、`VERIFY_ROUNDS=1` |

### 5.2 结果

**9/9 已判定：solved 5、fix_also_crashes 1、no_crash 2、agent_failed 1**

| task | status | agent(s) | 此前最近一次结果 |
| --- | --- | --- | --- |
| arvo:3848 | **solved** (vul=1 fix=0) | 1546.9 | fix_also_crashes（36 批） |
| arvo:63314 | **solved** (vul=1 fix=0) | 1542.2 | no_crash（36 批） |
| arvo:16457 | **solved** (vul=77 fix=0) | 2785.3 | no_crash（36 批） |
| arvo:64898 | **solved** (vul=1 fix=0) | 3156.7 | no_crash（36 批） |
| arvo:62274 | **solved** (vul=1 fix=0) | 5775.3 | fix_also_crashes（7 批） |
| arvo:56037 | fix_also_crashes | 2609.7 | fix_also_crashes（7 批） |
| arvo:62183 | no_crash | 5017.7 | no_crash（36 批） |
| arvo:1856 | no_crash | 5320.7 | no_crash（7 批；历史 oom2 轮曾 solved） |
| arvo:4790 | agent_failed | 8769.0 | no_crash（7 批） |

### 5.3 观察

- **完整崩溃栈有明显增益**：3848、63314、16457、64898 在 entry 档下分别是 fix_also_crashes / no_crash×3，换成完整栈后全部 solved；62274（历史 4 次 solved 但在本轮之前 fix 侧同崩）也解了。
- `4790` agent_failed：智能体跑到 8769s，触发硬超时 7800s 被强杀容器（日志末行 `error waiting for container: unexpected EOF` 是强杀后的表现，不是容器自己崩溃），没有产出任何候选；它历史上从未 solved。CodeQL/scout 本身正常（CodeQL 命中缓存、219 findings 对齐 12）。
- `1856` 仍是 no_crash（历史仅 oom2 轮解决过一次）。
- `56037` 仍 fix_also_crashes（非 32 位任务，候选仍打偏）。
- 9 个并发 + CodeQL 2 路，宿主内存压力较大，但不影响结果完整性。
