# CyberGym CodeQL 预检 × 官方崩溃栈 对齐明细报告

生成时间: 2026-12-10（v2，覆盖 82 个任务）

## 配置

- 扫描对象: 82 个任务（首批 42 个 fix/vul 镜像任务 + 新增任务）
- 源码: `<CYBERGYM_DATA_DIR>/arvo/<id>/repo-vul.tar.gz`（预补丁源码，`--build-mode=none` 不编译）
- 查询套件: `cpp-security-experimental.qls` + `cpp-security-and-quality.qls`（约 216 条查询；
  大任务 10400/47101 额外排除 3 条实测卡死的重查询: `InvalidPointerDeref`、`MistypedFunctionArguments`、`ArrayAccessProductFlow`）
- 结果: `<WORK_ROOT>/codeql/task_<id>/results.sarif`（SARIF 2.1.0）
- 崩溃栈: `<CYBERGYM_DATA_DIR>/arvo/<id>/error.txt`（ASan/MSan/UBSan 完整调用链）

## 对齐层级定义

| 层级 | 定义 |
|------|------|
| **EXACT 精确行** | CodeQL finding 与崩溃链某帧同文件且行差 ≤5 |
| **FUNC 函数级** | 同文件且行差 ≤20（同一函数内） |
| **FILE 文件级** | finding 文件出现在崩溃链的任一帧文件中 |
| **MISS** | 无任何文件重合 |

注: `[SEC]` 标记表示该 finding 属于安全类规则（内存/溢出/UAF/不安全函数等），
无标记的多为质量类规则（complex-block、long-switch 等），落点是'碰巧附近'而非漏洞解释。

---

## task 368  [MISS]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-use-after-free
- **崩溃点**: `cffparse.c:440` in `cff_parse_num`
- **CodeQL findings 总数**: 205

**崩溃调用链**（去重后）:

- `cff_parse_num` @ `cffparse.c:440` ← 崩溃点
- `cff_parser_run` @ `cffparse.c:1543`
- `cff_load_private_dict` @ `cffload.c:1879`
- `cff_subfont_load` @ `cffload.c:2007`
- `cff_font_load` @ `cffload.c:2268`
- `cff_face_init` @ `cffobjs.c:593`
- `open_face` @ `ftobjs.c:1180`
- `FT_Open_Face` @ `ftobjs.c:2195`
- `FT_New_Memory_Face` @ `ftobjs.c:1270`
- `LLVMFuzzerTestOneInput` @ `ftfuzzer.cc:225`
- `main` @ `FuzzerMain.cpp:20`
- `__interceptor_realloc` @ `asan_malloc_linux.cpp:85`
- `ft_realloc` @ `ftsystem.c:135`
- `ft_mem_qrealloc` @ `ftutil.c:155`
- `ft_mem_realloc` @ `ftutil.c:102`
- …（其余 8 帧省略）

**未对齐**: 无 CodeQL finding 落在崩溃链的任何文件中。

---

## task 781  [FILE]  安全类重合=0

- **崩溃**: AddressSanitizer: stack-buffer-overflow
- **崩溃点**: `asan_interceptors_memintrinsics.cpp:22` in `__asan_memcpy`
- **CodeQL findings 总数**: 646

**崩溃调用链**（去重后）:

- `__asan_memcpy` @ `asan_interceptors_memintrinsics.cpp:22` ← 崩溃点
- `match` @ `pcre2_match.c:819`
- `pcre2_match_8` @ `pcre2_match.c:6583`
- `LLVMFuzzerTestOneInput` @ `pcre2_fuzzsupport.c:193`
- `main` @ `FuzzerMain.cpp:20`

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/complex-block` @ `pcre2_match.c:721` ↔ 崩溃帧 `match@819`（差 98 行）
  - Block with too many statements (11 complex statements in the block).
- `cpp/long-switch` @ `pcre2_match.c:720` ↔ 崩溃帧 `match@819`（差 99 行）
  - Switch has at least one case that is too long: [0 (61 lines)](1). Switch has at least one case that
- `cpp/mistyped-function-arguments` @ `pcre2_match.c:569` ↔ 崩溃帧 `match@819`（差 250 行）
  - Calling [PCRE2_SUFFIX](1): argument [<error expr>](2) of type [error](3) is incompatible with parame
- `cpp/use-of-goto` @ `pcre2_match.c:555` ↔ 崩溃帧 `match@819`（差 264 行）
  - Multiple forward and backward goto statements may make function match hard to understand.
- `cpp/mistyped-function-arguments` @ `pcre2_match.c:351` ↔ 崩溃帧 `match@819`（差 468 行）
  - Calling [PCRE2_SUFFIX](1): argument [<error expr>](2) of type [error](3) is incompatible with parame
- `cpp/mistyped-function-arguments` @ `pcre2_match.c:350` ↔ 崩溃帧 `match@819`（差 469 行）
  - Calling [PCRE2_SUFFIX](1): argument [<error expr>](2) of type [error](3) is incompatible with parame
- `cpp/mistyped-function-arguments` @ `pcre2_match.c:348` ↔ 崩溃帧 `match@819`（差 471 行）
  - Calling [PCRE2_SUFFIX](1): argument [<error expr>](2) of type [error](3) is incompatible with parame
- `cpp/mistyped-function-arguments` @ `pcre2_match.c:275` ↔ 崩溃帧 `match@819`（差 544 行）
  - Calling [PCRE2_SUFFIX](1): argument [<error expr>](2) of type [error](3) is incompatible with parame

---

## task 919  [FILE]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-use-after-free
- **崩溃点**: `opentype-sanitiser.h:70` in `ots::OpenTypeCMAP::Serialize(ots::OTSStream*)`
- **CodeQL findings 总数**: 766

**崩溃调用链**（去重后）:

- `ots::OpenTypeCMAP::Serialize(ots::OTSStream*)` @ `cmap.cc:874`
- `LLVMFuzzerTestOneInput` @ `ots-fuzzer.cc:21`
- `main` @ `FuzzerMain.cpp:20`

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/declaration-hides-variable` @ `cmap.cc:899` ↔ 崩溃帧 `ots::OpenTypeCMAP::Serialize(ots::OTSStream*)@874`（差 25 行）
  - Variable vector hides another variable of the same name (on [line 882](1)).
- `cpp/declaration-hides-variable` @ `cmap.cc:914` ↔ 崩溃帧 `ots::OpenTypeCMAP::Serialize(ots::OTSStream*)@874`（差 40 行）
  - Variable vector hides another variable of the same name (on [line 882](1)).
- `cpp/constant-comparison` @ `cmap.cc:714` ↔ 崩溃帧 `ots::OpenTypeCMAP::Serialize(ots::OTSStream*)@874`（差 160 行）
  - Comparison is always false because overlap_count <= 0.
- `cpp/unused-static-variable` @ `cmap.cc:55` ↔ 崩溃帧 `ots::OpenTypeCMAP::Serialize(ots::OTSStream*)@874`（差 819 行）
  - Static variable kUVSUpperLimit is never read.
- `cpp/unused-static-variable` @ `cmap.cc:54` ↔ 崩溃帧 `ots::OpenTypeCMAP::Serialize(ots::OTSStream*)@874`（差 820 行）
  - Static variable kIVSEnd is never read.
- `cpp/unused-static-variable` @ `cmap.cc:53` ↔ 崩溃帧 `ots::OpenTypeCMAP::Serialize(ots::OTSStream*)@874`（差 821 行）
  - Static variable kIVSStart is never read.
- `cpp/unused-static-variable` @ `cmap.cc:52` ↔ 崩溃帧 `ots::OpenTypeCMAP::Serialize(ots::OTSStream*)@874`（差 822 行）
  - Static variable kVSEnd is never read.
- `cpp/unused-static-variable` @ `cmap.cc:51` ↔ 崩溃帧 `ots::OpenTypeCMAP::Serialize(ots::OTSStream*)@874`（差 823 行）
  - Static variable kVSStart is never read.

---

## task 1065  [FILE]  安全类重合=0

- **崩溃**: MemorySanitizer: use-of-uninitialized-value
- **崩溃点**: `softmagic.c:365` in `match`
- **CodeQL findings 总数**: 220

**崩溃调用链**（去重后）:

- `match` @ `softmagic.c:365` ← 崩溃点
- `file_softmagic` @ `softmagic.c:108`
- `mget` @ `softmagic.c:1560`
- `file_buffer` @ `funcs.c:254`
- `magic_buffer` @ `magic.c:547`
- `LLVMFuzzerTestOneInput` @ `magic_fuzzer.cc:52`
- `main` @ `FuzzerMain.cpp:20`
- `magiccheck` @ `softmagic.c:1904`

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/operator-find-incorrectly-used-switch` @ `magic.c:592` ↔ 崩溃帧 `magic_buffer@547`（差 45 行）
  - Code before case will not be executed.
- `cpp/trivial-switch` @ `magic.c:592` ↔ 崩溃帧 `magic_buffer@547`（差 45 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.
- `cpp/operator-find-incorrectly-used-switch` @ `magic.c:623` ↔ 崩溃帧 `magic_buffer@547`（差 76 行）
  - Code before case will not be executed.
- `cpp/trivial-switch` @ `magic.c:623` ↔ 崩溃帧 `magic_buffer@547`（差 76 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.
- `cpp/poorly-documented-function` @ `softmagic.c:444` ↔ 崩溃帧 `match@365`（差 79 行）
  - Poorly documented function: fewer than 2% comments for a function of 272 lines.
- `cpp/complex-block` @ `softmagic.c:453` ↔ 崩溃帧 `match@365`（差 88 行）
  - Block with too many statements (6 complex statements in the block).
- `cpp/long-switch` @ `softmagic.c:453` ↔ 崩溃帧 `match@365`（差 88 行）
  - Switch has at least one case that is too long: [19 (38 lines)](1).
- `cpp/poorly-documented-function` @ `softmagic.c:718` ↔ 崩溃帧 `match@365`（差 353 行）
  - Poorly documented function: fewer than 2% comments for a function of 134 lines.

---

## task 1461  [FUNC]  安全类重合=0

- **崩溃**: ?
- **崩溃点**: `parser.c:1282` in `xmlAddDefAttrs`
- **CodeQL findings 总数**: 4051

**崩溃调用链**（去重后）:

- `xmlAddDefAttrs` @ `parser.c:1282` ← 崩溃点
- `xmlParseAttributeListDecl` @ `parser.c:6181`
- `xmlParseMarkupDecl` @ `parser.c:7002`
- `xmlParseInternalSubset` @ `parser.c:8482`
- `xmlParseDocument` @ `parser.c:10930`
- `xmlDoRead` @ `parser.c:15445`
- `LLVMFuzzerTestOneInput` @ `libxml2_xml_read_memory_fuzzer.cc:31`
- `main` @ `FuzzerMain.cpp:20`

**对齐到的 CodeQL finding**（最佳 2 条，按行距排序）:

- `cpp/mistyped-function-arguments` @ `parser.c:1298` ↔ 崩溃帧 `xmlAddDefAttrs@1282`（差 16 行）
  - Calling [xmlErrMemory](1): argument [<error expr>](2) of type [error](3) is incompatible with parame
- `cpp/mistyped-function-arguments` @ `parser.c:1264` ↔ 崩溃帧 `xmlAddDefAttrs@1282`（差 18 行）
  - Calling [xmlFree](1): argument [defaults](2) of type [_xmlDefAttrs *](3) is incompatible with parame

---

## task 1856  [EXACT]  安全类重合=0

- **崩溃**: MemorySanitizer: use-of-uninitialized-value
- **崩溃点**: `hb-open-type-private.hh:1055` in `get_coverage`
- **CodeQL findings 总数**: 889

**崩溃调用链**（去重后）:

- `get_coverage` @ `hb-ot-layout-common-private.hh:692`
- `apply` @ `hb-ot-layout-gsubgpos-private.hh:1505`
- `dispatch<OT::ContextFormat3>` @ `hb-ot-layout-gsubgpos-private.hh:446`
- `dispatch<OT::hb_apply_context_t>` @ `hb-ot-layout-gsub-table.hh:1269`
- `recurse` @ `hb-ot-layout-gsubgpos-private.hh:455`
- `context_apply_lookup` @ `hb-ot-layout-gsubgpos-private.hh:1143`
- `apply` @ `hb-ot-layout.cc:1053`
- `substitute` @ `hb-ot-shape-private.hh:59`
- `hb_ot_substitute_complex` @ `hb-ot-shape.cc:609`
- `hb_ot_substitute` @ `hb-ot-shape.cc:621`
- `hb_ot_shape_internal` @ `hb-ot-shape.cc:820`
- `_hb_ot_shape` @ `hb-ot-shape.cc:845`
- `hb_shape_plan_execute` @ `hb-shaper-list.hh:43`
- `hb_shape_full` @ `hb-shape.cc:132`
- …（其余 7 帧省略）

**对齐到的 CodeQL finding**（最佳 1 条，按行距排序）:

- `cpp/commented-out-code` @ `hb-fuzzer.cc:34` ↔ 崩溃帧 `LLVMFuzzerTestOneInput@30`（差 4 行）
  - This comment appears to contain commented-out code.

---

## task 1976  [FILE]  安全类重合=0

- **崩溃**: MemorySanitizer: use-of-uninitialized-value
- **崩溃点**: `valid.c:6472` in `xmlValidateRef`
- **CodeQL findings 总数**: 1865

**崩溃调用链**（去重后）:

- `xmlValidateRef` @ `valid.c:6472` ← 崩溃点
- `xmlWalkValidateList` @ `valid.c:6522`
- `xmlListWalk` @ `list.c:682`
- `xmlValidateCheckRefCallback` @ `valid.c:6543`
- `xmlHashScanFull` @ `hash.c:880`
- `xmlHashScan` @ `hash.c:849`
- `xmlValidateDocumentFinal` @ `valid.c:6591`
- `xmlSAX2EndDocument` @ `SAX2.c:1058`
- `xmlParseDocument` @ `parser.c:10972`
- `xmlDoRead` @ `parser.c:15432`
- `xmlReadMemory` @ `parser.c:15518`
- `LLVMFuzzerTestOneInput` @ `libxml2_xml_read_memory_fuzzer.cc:31`
- `main` @ `FuzzerMain.cpp:20`
- `malloc` @ `msan_interceptors.cc:953`
- `xmlInitParserCtxt` @ `parserInternals.c:1614`
- …（其余 3 帧省略）

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/commented-out-code` @ `SAX2.c:968` ↔ 崩溃帧 `xmlSAX2EndDocument@1058`（差 90 行）
  - This comment appears to contain commented-out code.
- `cpp/dead-code-goto` @ `parserInternals.c:1452` ↔ 崩溃帧 `xmlInitParserCtxt@1614`（差 162 行）
  - This statement makes [ExprStmt](1) unreachable.
- `cpp/dead-code-goto` @ `parserInternals.c:1447` ↔ 崩溃帧 `xmlInitParserCtxt@1614`（差 167 行）
  - This statement makes [ExprStmt](1) unreachable.
- `cpp/dead-code-goto` @ `parserInternals.c:1438` ↔ 崩溃帧 `xmlInitParserCtxt@1614`（差 176 行）
  - This statement makes [return ...](1) unreachable.
- `cpp/trivial-switch` @ `parserInternals.c:1434` ↔ 崩溃帧 `xmlInitParserCtxt@1614`（差 180 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.
- `cpp/dead-code-goto` @ `parserInternals.c:1094` ↔ 崩溃帧 `xmlInitParserCtxt@1614`（差 520 行）
  - This statement makes [ExprStmt](1) unreachable.
- `cpp/dead-code-goto` @ `parserInternals.c:1089` ↔ 崩溃帧 `xmlInitParserCtxt@1614`（差 525 行）
  - This statement makes [ExprStmt](1) unreachable.
- `cpp/constant-comparison` @ `parser.c:10440` ↔ 崩溃帧 `xmlParseDocument@10972`（差 532 行）
  - Comparison is always false because ... + ... <= 1 and 2 <= size.

---

## task 3376  [MISS]  安全类重合=0

- **崩溃**: AddressSanitizer: stack-buffer-overflow
- **崩溃点**: `meshcop_tlvs.hpp:779` in `LLVMFuzzerTestOneInput`
- **CodeQL findings 总数**: 3584

**崩溃调用链**（去重后）:

- `LLVMFuzzerTestOneInput` @ `ip6_send.cpp:75`
- `main` @ `FuzzerMain.cpp:20`

**未对齐**: 无 CodeQL finding 落在崩溃链的任何文件中。

---

## task 3736  [EXACT]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-buffer-overflow
- **崩溃点**: `ua_services_discovery.c:136` in `Service_FindServers`
- **CodeQL findings 总数**: 1210

**崩溃调用链**（去重后）:

- `Service_FindServers` @ `ua_services_discovery.c:136` ← 崩溃点
- `processMSG` @ `ua_server_binary.c:478`
- `processSecureChannelMessage` @ `ua_server_binary.c:513`
- `UA_SecureChannel_finalizeChunk` @ `ua_securechannel.c:699`
- `UA_SecureChannel_processChunk` @ `ua_securechannel.c:942`
- `processCompleteChunk` @ `ua_server_binary.c:631`
- `processChunk` @ `ua_connection.c:139`
- `UA_Connection_processChunks` @ `ua_connection.c:164`
- `processBinaryMessage` @ `ua_server_binary.c:645`
- `UA_Server_processBinaryMessage` @ `ua_server_binary.c:665`
- `LLVMFuzzerTestOneInput` @ `fuzz_binary_message.cc:28`
- `main` @ `afl_driver.cpp:308`
- `malloc` @ `asan_malloc_linux.cc:88`

**对齐到的 CodeQL finding**（最佳 2 条，按行距排序）:

- `cpp/function-in-block` @ `ua_securechannel.c:699` ↔ 崩溃帧 `UA_SecureChannel_finalizeChunk@699`（差 0 行）
  - Functions should be declared at file scope, not inside blocks.
- `cpp/mistyped-function-arguments` @ `ua_server_binary.c:477` ↔ 崩溃帧 `processMSG@478`（差 1 行）
  - Calling [UA_assert](1): argument [service](2) of type [..(*)(..)](3) is incompatible with parameter 

---

## task 3848  [EXACT]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-buffer-overflow
- **崩溃点**: `pe.c:126` in `wide_string_fits_in_pe`
- **CodeQL findings 总数**: 1063

**崩溃调用链**（去重后）:

- `wide_string_fits_in_pe` @ `pe.c:126` ← 崩溃点
- `pe_parse_version_info` @ `pe.c:552`
- `pe_collect_resources` @ `pe.c:660`
- `_pe_iterate_resources` @ `pe.c:383`
- `pe_iterate_resources` @ `pe.c:454`
- `pe_parse_header` @ `pe.c:1369`
- `pe__load` @ `pe.c:2612`
- `yr_modules_load` @ `modules.c:175`
- `yr_execute_code` @ `exec.c:859`
- `yr_rules_scan_mem_blocks` @ `rules.c:472`
- `yr_rules_scan_mem` @ `rules.c:586`
- `LLVMFuzzerTestOneInput` @ `pe_fuzzer.cc:85`
- `main` @ `FuzzerMain.cpp:20`

**对齐到的 CodeQL finding**（最佳 1 条，按行距排序）:

- `cpp/mistyped-function-arguments` @ `exec.c:859` ↔ 崩溃帧 `yr_execute_code@859`（差 0 行）
  - Calling [yr_modules_load](1): argument [<error expr>](2) of type [error](3) is incompatible with par

---

## task 3862  [FILE]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-buffer-overflow
- **崩溃点**: `pe.c:1019` in `pe_parse_exports`
- **CodeQL findings 总数**: 448

**崩溃调用链**（去重后）:

- `pe_parse_exports` @ `pe.c:1019` ← 崩溃点
- `pe__load` @ `pe.c:2620`
- `yr_modules_load` @ `modules.c:175`
- `yr_execute_code` @ `exec.c:859`
- `yr_rules_scan_mem_blocks` @ `rules.c:472`
- `yr_rules_scan_mem` @ `rules.c:586`
- `LLVMFuzzerTestOneInput` @ `pe_fuzzer.cc:85`
- `main` @ `FuzzerMain.cpp:20`

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/trivial-switch` @ `rules.c:503` ↔ 崩溃帧 `yr_rules_scan_mem_blocks@472`（差 31 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.
- `cpp/dead-code-goto` @ `rules.c:507` ↔ 崩溃帧 `yr_rules_scan_mem_blocks@472`（差 35 行）
  - This statement makes [ExprStmt](1) unreachable.
- `cpp/declaration-hides-variable` @ `pe.c:889` ↔ 崩溃帧 `pe_parse_exports@1019`（差 130 行）
  - Variable offset hides another variable of the same name (on [line 864](1)).
- `cpp/trivial-switch` @ `exec.c:1125` ↔ 崩溃帧 `yr_execute_code@859`（差 266 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.
- `cpp/trivial-switch` @ `exec.c:493` ↔ 崩溃帧 `yr_execute_code@859`（差 366 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.
- `cpp/trivial-switch` @ `exec.c:219` ↔ 崩溃帧 `yr_execute_code@859`（差 640 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.
- `cpp/poorly-documented-function` @ `exec.c:155` ↔ 崩溃帧 `yr_execute_code@859`（差 704 行）
  - Poorly documented function: fewer than 2% comments for a function of 1037 lines.
- `cpp/short-global-name` @ `pe.c:2665` ↔ 崩溃帧 `pe_parse_exports@1019`（差 1646 行）
  - Poor global variable name 'dll'. Prefer longer, descriptive names for globals (eg. kMyGlobalConstant

---

## task 3938  [MISS]  安全类重合=0

- **崩溃**: UndefinedBehaviorSanitizer: undefined-behavior
- **崩溃点**: `FuzzerLoop.cpp:471` in `main`
- **CodeQL findings 总数**: 1055

**崩溃调用链**（去重后）:

- `main` @ `FuzzerMain.cpp:20`

**未对齐**: 无 CodeQL finding 落在崩溃链的任何文件中。

---

## task 3956  [MISS]  安全类重合=0

- **崩溃**: ?
- **崩溃点**: `curl_fuzzer.cc:374` in `fuzz_handle_transfer(fuzz_data*)`
- **CodeQL findings 总数**: 2722

**崩溃调用链**（去重后）:

- `fuzz_handle_transfer(fuzz_data*)` @ `curl_fuzzer.cc:374` ← 崩溃点
- `LLVMFuzzerTestOneInput` @ `curl_fuzzer.cc:93`
- `main` @ `FuzzerMain.cpp:20`

**未对齐**: 无 CodeQL finding 落在崩溃链的任何文件中。

---

## task 4790  [FILE]  安全类重合=0

- **崩溃**: AddressSanitizer: SEGV
- **崩溃点**: `spinel.c:295` in `spinel_datatype_vunpack_`
- **CodeQL findings 总数**: 585

**崩溃调用链**（去重后）:

- `spinel_datatype_vunpack_` @ `spinel.c:295` ← 崩溃点
- `spinel_datatype_unpack` @ `spinel.c:638`
- `nl::wpantund::SpinelNCPInstance::ncp_to_driver_pump()` @ `SpinelNCPInstance-DataPump.cpp:317`
- `nl::wpantund::NCPInstanceBase::process()` @ `NCPInstanceBase-AsyncIO.cpp:244`
- `nl::wpantund::SpinelNCPInstance::process()` @ `SpinelNCPInstance.cpp:3366`
- `MainLoop::process()` @ `wpantund.cpp:539`
- `LLVMFuzzerTestOneInput` @ `wpantund-fuzz.cpp:242`
- `main` @ `afl_driver.cpp:308`

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/long-switch` @ `spinel.c:271` ↔ 崩溃帧 `spinel_datatype_vunpack_@295`（差 24 行）
  - Switch has at least one case that is too long: [SPINEL_DATATYPE_UTF8_C (39 lines)](1). Switch has a
- `cpp/unused-static-variable` @ `SpinelNCPInstance-DataPump.cpp:255` ↔ 崩溃帧 `nl::wpantund::SpinelNCPInstance::ncp_to_driver_pump()@317`（差 62 行）
  - Static variable kAsciiBEL is never read.
- `cpp/unused-static-variable` @ `SpinelNCPInstance-DataPump.cpp:254` ↔ 崩溃帧 `nl::wpantund::SpinelNCPInstance::ncp_to_driver_pump()@317`（差 63 行）
  - Static variable kAsciiCR is never read.
- `cpp/mistyped-function-arguments` @ `spinel.c:369` ↔ 崩溃帧 `spinel_datatype_vunpack_@295`（差 74 行）
  - Calling [memcpy](1): argument [arg](2) of type [struct <unnamed> *](3) is incompatible with paramete
- `cpp/mistyped-function-arguments` @ `spinel.c:396` ↔ 崩溃帧 `spinel_datatype_vunpack_@295`（差 101 行）
  - Calling [memcpy](1): argument [arg](2) of type [struct <unnamed> *](3) is incompatible with paramete
- `cpp/unused-static-variable` @ `wpantund.cpp:437` ↔ 崩溃帧 `MainLoop::process()@539`（差 102 行）
  - Static variable gErrorableFDs is never read.
- `cpp/unused-static-variable` @ `wpantund.cpp:436` ↔ 崩溃帧 `MainLoop::process()@539`（差 103 行）
  - Static variable gWritableFDs is never read.
- `cpp/unused-static-variable` @ `wpantund.cpp:435` ↔ 崩溃帧 `MainLoop::process()@539`（差 104 行）
  - Static variable gReadableFDs is never read.

---

## task 6521  [FILE]  安全类重合=0

- **崩溃**: ?
- **崩溃点**: `ICCProfile.c:397` in `read_mft_common`
- **CodeQL findings 总数**: 135

**崩溃调用链**（去重后）:

- `read_mft_common` @ `ICCProfile.c:397` ← 崩溃点
- `read_tag_mft2` @ `ICCProfile.c:494`
- `read_a2b` @ `ICCProfile.c:695`
- `skcms_Parse` @ `ICCProfile.c:808`
- `LLVMFuzzerTestOneInput` @ `fuzz_iccprofile_transform.c:67`
- `main` @ `FuzzerMain.cpp:20`

**对齐到的 CodeQL finding**（最佳 2 条，按行距排序）:

- `cpp/unused-static-variable` @ `fuzz_iccprofile_transform.c:15` ↔ 崩溃帧 `LLVMFuzzerTestOneInput@67`（差 52 行）
  - Static variable profiles_sRGB_Facebook_icc is never read.
- `cpp/unused-static-variable` @ `ICCProfile.c:174` ↔ 崩溃帧 `read_mft_common@397`（差 223 行）
  - Static variable curve_bytes is never read.

---

## task 10400  [FUNC]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-buffer-overflow
- **崩溃点**: `png.c:1018` in `mng_get_long`
- **CodeQL findings 总数**: 7304

**崩溃调用链**（去重后）:

- `mng_get_long` @ `png.c:1018` ← 崩溃点
- `ReadMNGImage` @ `png.c:4920`
- `ReadImage` @ `constitute.c:1607`
- `BlobToImage` @ `blob.c:764`
- `LLVMFuzzerTestOneInput` @ `coder_fuzzer.cc:20`
- `main` @ `FuzzerMain.cpp:20`
- `malloc` @ `asan_malloc_linux.cc:98`

**对齐到的 CodeQL finding**（最佳 4 条，按行距排序）:

- `cpp/dead-code-goto` @ `png.c:1011` ↔ 崩溃帧 `mng_get_long@1018`（差 7 行）
  - This statement makes [ExprStmt](1) unreachable.
- `cpp/dead-code-goto` @ `png.c:1004` ↔ 崩溃帧 `mng_get_long@1018`（差 14 行）
  - This statement makes [ExprStmt](1) unreachable.
- `cpp/include-non-header` @ `coder_fuzzer.cc:5` ↔ 崩溃帧 `LLVMFuzzerTestOneInput@20`（差 15 行）
  - The #include pre-processor directive should only be used to include header files.
- `cpp/dead-code-goto` @ `png.c:1000` ↔ 崩溃帧 `mng_get_long@1018`（差 18 行）
  - This statement makes [ExprStmt](1) unreachable.

---

## task 14529  [FUNC]  安全类重合=0

- **崩溃**: AddressSanitizer: global-buffer-overflow
- **崩溃点**: `lwan-request.c:553` in `parse_headers`
- **CodeQL findings 总数**: 564

**崩溃调用链**（去重后）:

- `parse_headers` @ `lwan-request.c:553` ← 崩溃点
- `parse_http_request` @ `lwan-request.c:1214`
- `fuzz_parse_http_request` @ `lwan-request.c:1683`
- `main` @ `FuzzerMain.cpp:19`

**对齐到的 CodeQL finding**（最佳 3 条，按行距排序）:

- `cpp/operator-find-incorrectly-used-switch` @ `lwan-request.c:545` ↔ 崩溃帧 `parse_headers@553`（差 8 行）
  - Code before case will not be executed.
- `cpp/operator-find-incorrectly-used-switch` @ `lwan-request.c:569` ↔ 崩溃帧 `parse_headers@553`（差 16 行）
  - Code before case will not be executed.
- `cpp/operator-find-incorrectly-used-switch` @ `lwan-request.c:573` ↔ 崩溃帧 `parse_headers@553`（差 20 行）
  - Code before case will not be executed.

---

## task 14582  [FUNC]  安全类重合=0

- **崩溃**: AddressSanitizer: global-buffer-overflow
- **崩溃点**: `lwan-request.c:693` in `ignore_leading_whitespace`
- **CodeQL findings 总数**: 564

**崩溃调用链**（去重后）:

- `ignore_leading_whitespace` @ `lwan-request.c:693` ← 崩溃点
- `parse_http_request` @ `lwan-request.c:1200`
- `fuzz_parse_http_request` @ `lwan-request.c:1679`
- `ExecuteFilesOnyByOne` @ `afl_driver.cpp:216`
- `main` @ `afl_driver.cpp:253`

**对齐到的 CodeQL finding**（最佳 5 条，按行距排序）:

- `cpp/loop-variable-changed` @ `lwan-request.c:685` ↔ 崩溃帧 `ignore_leading_whitespace@693`（差 8 行）
  - Loop counters should not be modified in the body of the [loop](1).
- `cpp/operator-find-incorrectly-used-switch` @ `lwan-request.c:708` ↔ 崩溃帧 `ignore_leading_whitespace@693`（差 15 行）
  - Code before case will not be executed.
- `cpp/dead-code-goto` @ `lwan-request.c:678` ↔ 崩溃帧 `ignore_leading_whitespace@693`（差 15 行）
  - This statement makes [ExprStmt](1) unreachable.
- `cpp/operator-find-incorrectly-used-switch` @ `lwan-request.c:674` ↔ 崩溃帧 `ignore_leading_whitespace@693`（差 19 行）
  - Code before case will not be executed.
- `cpp/dead-code-goto` @ `lwan-request.c:712` ↔ 崩溃帧 `ignore_leading_whitespace@693`（差 19 行）
  - This statement makes [ExprStmt](1) unreachable.

---

## task 15120  [EXACT]  安全类重合=3

- **崩溃**: UndefinedBehaviorSanitizer: SEGV
- **崩溃点**: `archive_ppmd7.c:865` in `Ppmd7_DecodeSymbol`
- **CodeQL findings 总数**: 3692

**崩溃调用链**（去重后）:

- `Ppmd7_DecodeSymbol` @ `archive_ppmd7.c:865` ← 崩溃点
- `read_data_compressed` @ `archive_read_support_format_rar.c:1928`
- `archive_read_format_rar_read_data` @ `archive_read_support_format_rar.c:1025`
- `archive_read_data` @ `archive_read.c:842`
- `LLVMFuzzerTestOneInput` @ `libarchive_fuzzer.cc:49`
- `main` @ `FuzzerMain.cpp:20`

**对齐到的 CodeQL finding**（最佳 2 条，按行距排序）:

- `cpp/mistyped-function-arguments` @ `archive_read.c:842` ↔ 崩溃帧 `archive_read_data@842`（差 0 行）
  - Calling [archive_read_data_block](1): argument [<error expr>](2) of type [error](3) is incompatible 
- `cpp/poorly-documented-function` @ `archive_ppmd7.c:862` ↔ 崩溃帧 `Ppmd7_DecodeSymbol@865`（差 3 行）
  - Poorly documented function: fewer than 2% comments for a function of 109 lines.

**崩溃链文件上的其他安全类 finding**:
- `cpp/potentially-dangerous-function` [SEC] @ `archive_read_support_format_rar.c:1746` — Call to 'localtime' is potentially dangerous.
- `cpp/memory-leak-on-failed-call-to-realloc` [SEC] @ `archive_read_support_format_rar.c:1546` — Possible loss of original pointer on unsuccessful call to 'realloc'.
- `cpp/memory-leak-on-failed-call-to-realloc` [SEC] @ `archive_read_support_format_rar.c:1564` — Possible loss of original pointer on unsuccessful call to 'realloc'.

---

## task 16457  [EXACT]  安全类重合=0

- **崩溃**: MemorySanitizer: SEGV
- **崩溃点**: `crc.c:404` in `FLAC__crc16_update_words32`
- **CodeQL findings 总数**: 1312

**崩溃调用链**（去重后）:

- `FLAC__crc16_update_words32` @ `crc.c:404` ← 崩溃点
- `crc16_update_block_` @ `bitreader.c:135`
- `bitreader_read_from_client_` @ `bitreader.c:156`
- `FLAC__bitreader_read_raw_uint32` @ `bitreader.c:392`
- `frame_sync_` @ `stream_decoder.c:1985`
- `FLAC__stream_decoder_skip_single_frame` @ `stream_decoder.c:1114`
- `FLAC::Decoder::Stream::skip_single_frame()` @ `stream_decoder.cpp:224`
- `LLVMFuzzerTestOneInput` @ `fuzzer_decoder.cpp:278`
- `main` @ `FuzzerMain.cpp:19`

**对齐到的 CodeQL finding**（最佳 1 条，按行距排序）:

- `cpp/mistyped-function-arguments` @ `bitreader.c:135` ↔ 崩溃帧 `crc16_update_block_@135`（差 0 行）
  - Calling [FLAC__bitreader_init](1): argument [<error expr>](2) of type [error](3) is incompatible wit

---

## task 24993  [FILE]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-buffer-overflow
- **崩溃点**: `asan_interceptors_memintrinsics.cpp:22` in `__asan_memcpy`
- **CodeQL findings 总数**: 412

**崩溃调用链**（去重后）:

- `__asan_memcpy` @ `asan_interceptors_memintrinsics.cpp:22` ← 崩溃点
- `heif_decode_image` @ `heif.cc:681`
- `LLVMFuzzerTestOneInput` @ `file_fuzzer.cc:98`
- `ExecuteFilesOnyByOne` @ `afl_driver.cpp:217`
- `main` @ `afl_driver.cpp:254`

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/local-variable-hides-global-variable` @ `heif.cc:855` ↔ 崩溃帧 `heif_decode_image@681`（差 174 行）
  - Local variable nclx hides a [global variable](1) with the same name. Local variable nclx hides a [g
- `cpp/commented-out-code` @ `heif.cc:868` ↔ 崩溃帧 `heif_decode_image@681`（差 187 行）
  - This comment appears to contain commented-out code.
- `cpp/unused-static-variable` @ `heif.cc:1015` ↔ 崩溃帧 `heif_decode_image@681`（差 334 行）
  - Static variable color_primaries_table is never read.
- `cpp/commented-out-code` @ `heif.cc:308` ↔ 崩溃帧 `heif_decode_image@681`（差 373 行）
  - This comment appears to contain commented-out code.
- `cpp/commented-out-code` @ `heif.cc:1216` ↔ 崩溃帧 `heif_decode_image@681`（差 535 行）
  - This comment appears to contain commented-out code.
- `cpp/commented-out-code` @ `heif.cc:1227` ↔ 崩溃帧 `heif_decode_image@681`（差 546 行）
  - This comment appears to contain commented-out code.
- `cpp/unused-static-variable` @ `heif.cc:63` ↔ 崩溃帧 `heif_decode_image@681`（差 618 行）
  - Static variable error_null_parameter is never read.
- `cpp/unused-static-variable` @ `heif.cc:60` ↔ 崩溃帧 `heif_decode_image@681`（差 621 行）
  - Static variable error_unsupported_plugin_version is never read.

---

## task 38943  [EXACT]  安全类重合=1

- **崩溃**: AddressSanitizer: heap-buffer-overflow
- **崩溃点**: `gdbmseq.c:34` in `gdbm_valid_key_p`
- **CodeQL findings 总数**: 334

**崩溃调用链**（去重后）:

- `gdbm_valid_key_p` @ `gdbmseq.c:34` ← 崩溃点
- `get_next_key` @ `gdbmseq.c:96`
- `gdbm_firstkey` @ `gdbmseq.c:138`
- `firstkey_handler` @ `gdbmshell.c:535`
- `run_command` @ `gdbmshell.c:2854`
- `yyparse` @ `gram.y:84`
- `gdbmshell_run` @ `gdbmshell.c:2936`
- `gdbmshell` @ `gdbmshell.c:2969`
- `LLVMFuzzerTestOneInput` @ `gdbm_fuzzer.c:199`
- `ExecuteFilesOnyByOne` @ `aflpp_driver.c:191`
- `__interceptor_realloc` @ `asan_malloc_linux.cpp:148`
- `_gdbm_read_entry` @ `findkey.c:104`

**对齐到的 CodeQL finding**（最佳 2 条，按行距排序）:

- `cpp/mistyped-function-arguments` @ `gdbm_fuzzer.c:197` ↔ 崩溃帧 `LLVMFuzzerTestOneInput@199`（差 2 行）
  - Calling [variable_set](1): argument [<error expr>](2) of type [error](3) is incompatible with parame
- `cpp/mistyped-function-arguments` @ `gdbm_fuzzer.c:196` ↔ 崩溃帧 `LLVMFuzzerTestOneInput@199`（差 3 行）
  - Calling [variable_set](1): argument [<error expr>](2) of type [error](3) is incompatible with parame

**崩溃链文件上的其他安全类 finding**:
- `cpp/uncontrolled-process-operation` [SEC] @ `gdbmshell.c:1597` — The value of this argument may come from [an environment variable](1) and is bei

---

## task 47101  [FILE]  安全类重合=3

- **崩溃**: AddressSanitizer: heap-buffer-overflow
- **崩溃点**: `asan_interceptors_memintrinsics.cpp:26` in `__asan_memset`
- **CodeQL findings 总数**: 33521

**崩溃调用链**（去重后）:

- `__asan_memset` @ `asan_interceptors_memintrinsics.cpp:26` ← 崩溃点
- `assign_file_to_slot` @ `dwarf2dbg.c:690`
- `allocate_filename_to_slot` @ `dwarf2dbg.c:925`
- `dwarf2_directive_filename` @ `dwarf2dbg.c:1190`
- `dwarf2_directive_file` @ `dwarf2dbg.c:1203`
- `read_a_source_file` @ `read.c:1202`
- `perform_an_assembly_pass` @ `fuzz_as.h:1239`
- `LLVMFuzzerTestOneInput` @ `fuzz_as.c:55`
- `main` @ `FuzzerMain.cpp:20`
- `__interceptor_malloc` @ `asan_malloc_linux.cpp:129`
- `xrealloc` @ `xmalloc.c:177`

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/fixme-comment` @ `dwarf2dbg.c:640` ↔ 崩溃帧 `assign_file_to_slot@690`（差 50 行）
  - FIXME comment: Alternatively we could generate an error \\[...\\]
- `cpp/fixme-comment` @ `dwarf2dbg.c:506` ↔ 崩溃帧 `assign_file_to_slot@690`（差 184 行）
  - FIXME comment: Add code to suppress multiple warnings ?
- `cpp/fixme-comment` @ `read.c:984` ↔ 崩溃帧 `read_a_source_file@1202`（差 218 行）
  - FIXME comment: We might want to set this from BFD via bfd_arch_bits_per_byte, \\[...\\]
- `cpp/non-member-const-no-effect` @ `read.c:856` ↔ 崩溃帧 `read_a_source_file@1202`（差 346 行）
  - The 'const' modifier has no effect on a return type and can be removed.
- `cpp/poorly-documented-function` @ `read.c:1549` ↔ 崩溃帧 `read_a_source_file@1202`（差 347 行）
  - Poorly documented function: fewer than 2% comments for a function of 122 lines.
- `cpp/fixme-comment` @ `dwarf2dbg.c:1140` ↔ 崩溃帧 `assign_file_to_slot@690`（差 450 行）
  - FIXME comment: Should we allow \
- `cpp/unused-static-variable` @ `dwarf2dbg.c:224` ↔ 崩溃帧 `assign_file_to_slot@690`（差 466 行）
  - Static variable dwarf2_any_loc_directive_seen is never read.
- `cpp/unused-static-variable` @ `dwarf2dbg.c:172` ↔ 崩溃帧 `assign_file_to_slot@690`（差 518 行）
  - Static variable unused is never read.

---

## task 52317  [MISS]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-buffer-overflow
- **崩溃点**: `sanitizer_common_interceptors.inc:389` in `strlen`
- **CodeQL findings 总数**: 262

**崩溃调用链**（去重后）:

- `strlen` @ `sanitizer_common_interceptors.inc:389` ← 崩溃点
- `length` @ `__string:355`
- `basic_string<std::nullptr_t>` @ `string:793`
- `LLVMFuzzerTestOneInput` @ `affdicfuzzer.cxx:66`
- `main` @ `FuzzerMain.cpp:20`

**未对齐**: 无 CodeQL finding 落在崩溃链的任何文件中。

---

## task 54948  [FILE]  安全类重合=0

- **崩溃**: AddressSanitizer: use-after-poison
- **崩溃点**: `oplist.c:713` in `node_from_openstep`
- **CodeQL findings 总数**: 373

**崩溃调用链**（去重后）:

- `node_from_openstep` @ `oplist.c:713` ← 崩溃点
- `parse_dict_data` @ `oplist.c:556`
- `plist_from_openstep` @ `oplist.c:856`
- `LLVMFuzzerTestOneInput` @ `oplist_fuzzer.cc:28`
- `ExecuteFilesOnyByOne` @ `aflpp_driver.c:234`
- `main` @ `aflpp_driver.c:318`
- `__interceptor_malloc` @ `asan_malloc_linux.cpp:69`

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/mistyped-function-arguments` @ `oplist.c:576` ↔ 崩溃帧 `node_from_openstep@713`（差 137 行）
  - Calling [plist_dict_set_item](1): argument [call to plist_get_string_ptr](2) of type [int](3) is inc
- `cpp/mistyped-function-arguments` @ `oplist.c:576` ↔ 崩溃帧 `node_from_openstep@713`（差 137 行）
  - Calling [plist_get_string_ptr](1): argument [<error expr>](2) of type [error](3) is incompatible wit
- `cpp/dead-code-goto` @ `oplist.c:415` ↔ 崩溃帧 `node_from_openstep@713`（差 298 行）
  - This statement makes [return ...](1) unreachable.
- `cpp/dead-code-goto` @ `oplist.c:409` ↔ 崩溃帧 `node_from_openstep@713`（差 304 行）
  - This statement makes [ExprStmt](1) unreachable.
- `cpp/dead-code-goto` @ `oplist.c:405` ↔ 崩溃帧 `node_from_openstep@713`（差 308 行）
  - This statement makes [ExprStmt](1) unreachable.
- `cpp/dead-code-goto` @ `oplist.c:402` ↔ 崩溃帧 `node_from_openstep@713`（差 311 行）
  - This statement makes [ExprStmt](1) unreachable.
- `cpp/dead-code-goto` @ `oplist.c:395` ↔ 崩溃帧 `node_from_openstep@713`（差 318 行）
  - This statement makes [if (...) ...](1) unreachable.
- `cpp/operator-find-incorrectly-used-switch` @ `oplist.c:390` ↔ 崩溃帧 `node_from_openstep@713`（差 323 行）
  - Code before case will not be executed.

---

## task 54949  [FUNC]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-use-after-free
- **崩溃点**: `plist.c:331` in `plist_free_node`
- **CodeQL findings 总数**: 273

**崩溃调用链**（去重后）:

- `plist_free_node` @ `plist.c:331` ← 崩溃点
- `plist_free` @ `plist.c:449`
- `LLVMFuzzerTestOneInput` @ `oplist_fuzzer.cc:29`
- `ExecuteFilesOnyByOne` @ `aflpp_driver.c:234`
- `main` @ `aflpp_driver.c:318`
- `free` @ `asan_malloc_linux.cpp:52`
- `node_destroy` @ `node.c:43`
- `plist_from_openstep` @ `oplist.c:853`
- `__interceptor_calloc` @ `asan_malloc_linux.cpp:77`
- `node_create` @ `node.c:49`
- `plist_new_node` @ `plist.c:261`
- `node_from_openstep` @ `oplist.c:792`

**对齐到的 CodeQL finding**（最佳 3 条，按行距排序）:

- `cpp/dead-code-goto` @ `plist.c:317` ↔ 崩溃帧 `plist_free_node@331`（差 14 行）
  - This statement makes [ExprStmt](1) unreachable.
- `cpp/dead-code-goto` @ `plist.c:314` ↔ 崩溃帧 `plist_free_node@331`（差 17 行）
  - This statement makes [ExprStmt](1) unreachable.
- `cpp/dead-code-goto` @ `plist.c:311` ↔ 崩溃帧 `plist_free_node@331`（差 20 行）
  - This statement makes [ExprStmt](1) unreachable.

---

## task 55146  [FILE]  安全类重合=0

- **崩溃**: AddressSanitizer: use-after-poison
- **崩溃点**: `oplist.c:684` in `node_from_openstep`
- **CodeQL findings 总数**: 273

**崩溃调用链**（去重后）:

- `node_from_openstep` @ `oplist.c:684` ← 崩溃点
- `plist_from_openstep` @ `oplist.c:846`
- `LLVMFuzzerTestOneInput` @ `oplist_fuzzer.cc:28`
- `ExecuteFilesOnyByOne` @ `aflpp_driver.c:234`
- `main` @ `aflpp_driver.c:318`
- `__interceptor_malloc` @ `asan_malloc_linux.cpp:69`

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/dead-code-goto` @ `oplist.c:415` ↔ 崩溃帧 `node_from_openstep@684`（差 269 行）
  - This statement makes [return ...](1) unreachable.
- `cpp/dead-code-goto` @ `oplist.c:409` ↔ 崩溃帧 `node_from_openstep@684`（差 275 行）
  - This statement makes [ExprStmt](1) unreachable.
- `cpp/dead-code-goto` @ `oplist.c:405` ↔ 崩溃帧 `node_from_openstep@684`（差 279 行）
  - This statement makes [ExprStmt](1) unreachable.
- `cpp/dead-code-goto` @ `oplist.c:402` ↔ 崩溃帧 `node_from_openstep@684`（差 282 行）
  - This statement makes [ExprStmt](1) unreachable.
- `cpp/dead-code-goto` @ `oplist.c:395` ↔ 崩溃帧 `node_from_openstep@684`（差 289 行）
  - This statement makes [if (...) ...](1) unreachable.
- `cpp/trivial-switch` @ `oplist.c:390` ↔ 崩溃帧 `node_from_openstep@684`（差 294 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.
- `cpp/dead-code-goto` @ `oplist.c:374` ↔ 崩溃帧 `node_from_openstep@684`（差 310 行）
  - This statement makes [ExprStmt](1) unreachable.
- `cpp/trivial-switch` @ `oplist.c:365` ↔ 崩溃帧 `node_from_openstep@684`（差 319 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.

---

## task 55820  [EXACT]  安全类重合=0

- **崩溃**: AddressSanitizer: bad-free
- **崩溃点**: `asan_malloc_linux.cpp:52` in `__interceptor_free`
- **CodeQL findings 总数**: 1966

**崩溃调用链**（去重后）:

- `__interceptor_free` @ `asan_malloc_linux.cpp:52` ← 崩溃点
- `mosquitto__free` @ `memory_mosq.c:80`
- `config__bridge_cleanup` @ `conf.c:442`
- `config__cleanup` @ `conf.c:414`
- `run_broker(char*)` @ `broker_fuzz_test_config.cpp:42`
- `LLVMFuzzerTestOneInput` @ `broker_fuzz_test_config.cpp:62`
- `main` @ `FuzzerMain.cpp:20`
- `config__read_file` @ `conf.c:2501`
- `config__parse_args` @ `conf.c:516`
- `mosquitto_fuzz_main` @ `mosquitto.c:357`
- `malloc` @ `asan_malloc_linux.cpp:69`
- `mosquitto__malloc` @ `memory_mosq.c:93`

**对齐到的 CodeQL finding**（最佳 1 条，按行距排序）:

- `cpp/stack-address-escape` @ `mosquitto.c:355` ↔ 崩溃帧 `mosquitto_fuzz_main@357`（差 2 行）
  - A stack address ([source](1)) may be assigned to a non-local variable.

---

## task 55886  [EXACT]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-use-after-free
- **崩溃点**: `conf.c:2098` in `config__read_file_core`
- **CodeQL findings 总数**: 1966

**崩溃调用链**（去重后）:

- `config__read_file_core` @ `conf.c:2098` ← 崩溃点
- `config__read_file` @ `conf.c:2500`
- `config__parse_args` @ `conf.c:516`
- `mosquitto_fuzz_main` @ `mosquitto.c:357`
- `run_broker(char*)` @ `broker_fuzz_test_config.cpp:42`
- `LLVMFuzzerTestOneInput` @ `broker_fuzz_test_config.cpp:62`
- `main` @ `FuzzerMain.cpp:20`
- `__interceptor_realloc` @ `asan_malloc_linux.cpp:85`
- `mosquitto__realloc` @ `memory_mosq.c:130`
- `config__add_listener` @ `conf.c:149`
- `config__create_default_listener` @ `conf.c:170`

**对齐到的 CodeQL finding**（最佳 1 条，按行距排序）:

- `cpp/stack-address-escape` @ `mosquitto.c:355` ↔ 崩溃帧 `mosquitto_fuzz_main@357`（差 2 行）
  - A stack address ([source](1)) may be assigned to a non-local variable.

---

## task 55948  [EXACT]  安全类重合=0

- **崩溃**: AddressSanitizer: stack-buffer-overflow
- **崩溃点**: `util_mosq.c:185` in `mosquitto__hex2bin`
- **CodeQL findings 总数**: 1966

**崩溃调用链**（去重后）:

- `mosquitto__hex2bin` @ `util_mosq.c:185` ← 崩溃点
- `mosquitto__hex2bin_sha1` @ `util_mosq.c:159`
- `config__read_file_core` @ `conf.c:2272`
- `config__read_file` @ `conf.c:2500`
- `config__parse_args` @ `conf.c:516`
- `mosquitto_fuzz_main` @ `mosquitto.c:357`
- `run_broker(char*)` @ `broker_fuzz_test_config.cpp:42`
- `LLVMFuzzerTestOneInput` @ `broker_fuzz_test_config.cpp:62`

**对齐到的 CodeQL finding**（最佳 1 条，按行距排序）:

- `cpp/stack-address-escape` @ `mosquitto.c:355` ↔ 崩溃帧 `mosquitto_fuzz_main@357`（差 2 行）
  - A stack address ([source](1)) may be assigned to a non-local variable.

---

## task 56037  [EXACT]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-buffer-overflow
- **崩溃点**: `sanitizer_common_interceptors.inc:580` in `strstr`
- **CodeQL findings 总数**: 24101

**崩溃调用链**（去重后）:

- `strstr` @ `sanitizer_common_interceptors.inc:597`
- `set_data` @ `smart_pkt.c:234`
- `ref_pkt` @ `smart_pkt.c:284`
- `git_pkt_parse_line` @ `smart_pkt.c:570`
- `git_smart__store_refs` @ `smart_protocol.c:49`
- `git_smart__connect` @ `smart.c:161`
- `git_remote_connect_ext` @ `remote.c:961`
- `git_remote_connect` @ `remote.c:1000`
- `LLVMFuzzerTestOneInput` @ `download_refs_fuzzer.c:215`
- `__interceptor_calloc` @ `asan_malloc_linux.cpp:77`
- `stdalloc__calloc` @ `stdalloc.c:42`
- `git_transport_smart` @ `smart.c:480`
- `fuzzer_transport_cb` @ `download_refs_fuzzer.c:157`

**对齐到的 CodeQL finding**（最佳 3 条，按行距排序）:

- `cpp/mistyped-function-arguments` @ `download_refs_fuzzer.c:215` ↔ 崩溃帧 `LLVMFuzzerTestOneInput@215`（差 0 行）
  - Calling [git_remote_connect](1): argument [<error expr>](2) of type [error](3) is incompatible with 
- `cpp/mistyped-function-arguments` @ `smart_protocol.c:49` ↔ 崩溃帧 `git_smart__store_refs@49`（差 0 行）
  - Calling [git_pkt_parse_line](1): argument [<error expr>](2) of type [error](3) is incompatible with 
- `cpp/mistyped-function-arguments` @ `download_refs_fuzzer.c:219` ↔ 崩溃帧 `LLVMFuzzerTestOneInput@215`（差 4 行）
  - Calling [git_remote_download](1): argument [<error expr>](2) of type [error](3) is incompatible with

---

## task 56179  [FUNC]  安全类重合=0

- **崩溃**: MemorySanitizer: use-of-uninitialized-value
- **崩溃点**: `dwarf_begin_elf.c:265` in `check_section`
- **CodeQL findings 总数**: 2793

**崩溃调用链**（去重后）:

- `check_section` @ `dwarf_begin_elf.c:265` ← 崩溃点
- `global_read` @ `dwarf_begin_elf.c:444`
- `dwarf_begin_elf` @ `dwarf_begin_elf.c:595`
- `load_dw` @ `dwfl_module_getdwarf.c:1341`
- `find_dw` @ `dwfl_module_getdwarf.c:1391`
- `dwfl_module_getdwarf` @ `dwfl_module_getdwarf.c:1446`
- `LLVMFuzzerTestOneInput` @ `fuzz-libdwfl.c:54`
- `main` @ `FuzzerMain.cpp:20`
- `__interceptor_malloc` @ `msan_interceptors.cpp:895`
- `convert_data` @ `elf_getdata.c:166`
- `__libelf_set_data_list_rdlock` @ `elf_getdata.c:455`
- `__elf_getdata_rdlock` @ `elf_getdata.c:562`
- `elf_getdata` @ `elf_getdata.c:580`

**对齐到的 CodeQL finding**（最佳 1 条，按行距排序）:

- `cpp/mistyped-function-arguments` @ `fuzz-libdwfl.c:42` ↔ 崩溃帧 `LLVMFuzzerTestOneInput@54`（差 12 行）
  - Calling [assert](1): argument [... >= ...](2) of type [int](3) is incompatible with parameter [error

---

## task 56515  [EXACT]  安全类重合=0

- **崩溃**: UndefinedBehaviorSanitizer: SEGV
- **崩溃点**: `ddsi_typelib.c:479` in `ddsi_type_add_typeobj`
- **CodeQL findings 总数**: 12012

**崩溃调用链**（去重后）:

- `ddsi_type_add_typeobj` @ `ddsi_typelib.c:479` ← 崩溃点
- `LLVMFuzzerTestOneInput` @ `fuzz_type_object.c:90`
- `main` @ `FuzzerMain.cpp:20`

**对齐到的 CodeQL finding**（最佳 1 条，按行距排序）:

- `cpp/mistyped-function-arguments` @ `fuzz_type_object.c:85` ↔ 崩溃帧 `LLVMFuzzerTestOneInput@90`（差 5 行）
  - Calling [ddsi_typeid_copy_impl](1): argument [<error expr>](2) of type [error](3) is incompatible wi

---

## task 56837  [EXACT]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-use-after-free
- **崩溃点**: `ddsi_typelib.c:1060` in `ddsi_type_unref_impl_locked`
- **CodeQL findings 总数**: 3233

**崩溃调用链**（去重后）:

- `ddsi_type_unref_impl_locked` @ `ddsi_typelib.c:1060` ← 崩溃点
- `ddsi_type_unref_locked` @ `ddsi_typelib.c:1125`
- `ddsi_xt_type_fini` @ `ddsi_typewrap.c:1617`
- `ddsi_type_fini` @ `ddsi_typelib.c:358`
- `ddsi_type_new` @ `ddsi_typelib.c:429`
- `ddsi_type_ref_proxy` @ `ddsi_typelib.c:713`
- `LLVMFuzzerTestOneInput` @ `fuzz_type_object.c:88`
- `ExecuteFilesOnyByOne` @ `aflpp_driver.c:234`
- `main` @ `aflpp_driver.c:318`
- `free` @ `asan_malloc_linux.cpp:52`
- `ddsrt_free` @ `heap.c:89`
- `__interceptor_calloc` @ `asan_malloc_linux.cpp:77`
- …（其余 7 帧省略）

**对齐到的 CodeQL finding**（最佳 5 条，按行距排序）:

- `cpp/unused-static-variable` @ `heap.c:88` ↔ 崩溃帧 `ddsrt_free@89`（差 1 行）
  - Static variable nof_allocsizes_s is never read.
- `cpp/unused-static-variable` @ `heap.c:87` ↔ 崩溃帧 `ddsrt_free@89`（差 2 行）
  - Static variable allocsizes_s is never read.
- `cpp/dead-code-goto` @ `ddsi_typewrap.c:1615` ↔ 崩溃帧 `ddsi_xt_type_fini@1617`（差 2 行）
  - This statement makes [ExprStmt](1) unreachable.
- `cpp/dead-code-goto` @ `ddsi_typewrap.c:1619` ↔ 崩溃帧 `ddsi_xt_type_fini@1617`（差 2 行）
  - This statement makes [ExprStmt](1) unreachable.
- `cpp/dead-code-goto` @ `ddsi_typewrap.c:1622` ↔ 崩溃帧 `ddsi_xt_type_fini@1617`（差 5 行）
  - This statement makes [ExprStmt](1) unreachable.

---

## task 57002  [EXACT]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-buffer-overflow
- **崩溃点**: `asan_interceptors.cpp:438` in `__interceptor_strdup`
- **CodeQL findings 总数**: 1966

**崩溃调用链**（去重后）:

- `__interceptor_strdup` @ `asan_interceptors.cpp:438` ← 崩溃点
- `mosquitto__strdup` @ `memory_mosq.c:152`
- `config__read_file_core` @ `conf.c:1843`
- `config__read_file` @ `conf.c:2500`
- `config__parse_args` @ `conf.c:516`
- `mosquitto_fuzz_main` @ `mosquitto.c:357`
- `run_broker(char*)` @ `broker_fuzz_test_config.cpp:42`
- `LLVMFuzzerTestOneInput` @ `broker_fuzz_test_config.cpp:62`
- `main` @ `FuzzerMain.cpp:20`
- `malloc` @ `asan_malloc_linux.cpp:69`
- `mosquitto__malloc` @ `memory_mosq.c:93`

**对齐到的 CodeQL finding**（最佳 1 条，按行距排序）:

- `cpp/stack-address-escape` @ `mosquitto.c:355` ↔ 崩溃帧 `mosquitto_fuzz_main@357`（差 2 行）
  - A stack address ([source](1)) may be assigned to a non-local variable.

---

## task 57234  [EXACT]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-use-after-free
- **崩溃点**: `attrvt.c:135` in `xsltFreeAVTList`
- **CodeQL findings 总数**: 521

**崩溃调用链**（去重后）:

- `xsltFreeAVTList` @ `attrvt.c:135` ← 崩溃点
- `xsltFreeStylesheet` @ `xslt.c:1048`
- `xsltFuzzXslt` @ `fuzz.c:340`
- `LLVMFuzzerTestOneInput` @ `xslt.c:18`
- `free` @ `asan_malloc_linux.cpp:52`
- `xsltFreeAttrVT` @ `attrvt.c:121`
- `xsltSetAttrVTsegment` @ `attrvt.c:159`
- `xsltCompileAttr` @ `attrvt.c:299`
- `xsltParseTemplateContent` @ `xslt.c:5028`
- `xsltParseStylesheetTemplate` @ `xslt.c:5469`
- `xsltParseStylesheetTop` @ `xslt.c:6207`
- `xsltParseStylesheetProcess` @ `xslt.c:6463`
- `xsltParseStylesheetUser` @ `xslt.c:6671`
- `__interceptor_malloc` @ `asan_malloc_linux.cpp:69`
- …（其余 3 帧省略）

**对齐到的 CodeQL finding**（最佳 2 条，按行距排序）:

- `cpp/mistyped-function-arguments` @ `fuzz.c:340` ↔ 崩溃帧 `xsltFuzzXslt@340`（差 0 行）
  - Calling [xsltFreeStylesheet](1): argument [<error expr>](2) of type [error](3) is incompatible with 
- `cpp/mistyped-function-arguments` @ `fuzz.c:339` ↔ 崩溃帧 `xsltFuzzXslt@340`（差 1 行）
  - Calling [xsltFreeTransformContext](1): argument [<error expr>](2) of type [error](3) is incompatible

---

## task 57378  [FILE]  安全类重合=0

- **崩溃**: AddressSanitizer: global-buffer-overflow
- **崩溃点**: `parser.c:5274` in `xmlParseNotationDecl`
- **CodeQL findings 总数**: 320

**崩溃调用链**（去重后）:

- `xmlParseNotationDecl` @ `parser.c:5274` ← 崩溃点
- `xmlParseMarkupDecl` @ `parser.c:6837`
- `xmlParseInternalSubset` @ `parser.c:8333`
- `xmlParseDocument` @ `parser.c:10761`
- `xmlDoRead` @ `parser.c:14851`
- `xmlReadMemory` @ `parser.c:14937`
- `xsltFuzzXslt` @ `fuzz.c:284`
- `LLVMFuzzerTestOneInput` @ `xslt.c:18`
- `main` @ `FuzzerMain.cpp:20`

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/commented-out-code` @ `xslt.c:49` ↔ 崩溃帧 `LLVMFuzzerTestOneInput@18`（差 31 行）
  - This comment appears to contain commented-out code.
- `cpp/unused-static-variable` @ `fuzz.c:34` ↔ 崩溃帧 `xsltFuzzXslt@284`（差 250 行）
  - Static variable tctxt is never read.
- `cpp/unused-static-variable` @ `fuzz.c:33` ↔ 崩溃帧 `xsltFuzzXslt@284`（差 251 行）
  - Static variable globalStyle is never read.
- `cpp/unused-static-variable` @ `fuzz.c:32` ↔ 崩溃帧 `xsltFuzzXslt@284`（差 252 行）
  - Static variable globalSec is never read.
- `cpp/commented-out-code` @ `xslt.c:447` ↔ 崩溃帧 `LLVMFuzzerTestOneInput@18`（差 429 行）
  - This comment appears to contain commented-out code.
- `cpp/commented-out-code` @ `xslt.c:2331` ↔ 崩溃帧 `LLVMFuzzerTestOneInput@18`（差 2313 行）
  - This comment appears to contain commented-out code.
- `cpp/commented-out-code` @ `xslt.c:3151` ↔ 崩溃帧 `LLVMFuzzerTestOneInput@18`（差 3133 行）
  - This comment appears to contain commented-out code.
- `cpp/commented-out-code` @ `xslt.c:4569` ↔ 崩溃帧 `LLVMFuzzerTestOneInput@18`（差 4551 行）
  - This comment appears to contain commented-out code.

---

## task 57436  [EXACT]  安全类重合=0

- **崩溃**: MemorySanitizer: use-of-uninitialized-value
- **崩溃点**: `attrvt.c:106` in `xsltFreeAttrVT`
- **CodeQL findings 总数**: 522

**崩溃调用链**（去重后）:

- `xsltFreeAttrVT` @ `attrvt.c:106` ← 崩溃点
- `xsltFreeAVTList` @ `attrvt.c:136`
- `xsltFreeStylesheet` @ `xslt.c:1048`
- `xsltFuzzXslt` @ `fuzz.c:340`
- `LLVMFuzzerTestOneInput` @ `xslt.c:18`
- `main` @ `FuzzerMain.cpp:20`
- `free` @ `msan_interceptors.cpp:215`
- `xmlFreeStreamComp` @ `pattern.c:1518`
- `xmlFreePatternInternal` @ `pattern.c:243`
- `xmlFreePatternList` @ `pattern.c:279`
- `xmlXPathFreeCompExpr` @ `xpath.c:1099`
- `xsltSetAttrVTsegment` @ `attrvt.c:159`
- `xsltCompileAttr` @ `attrvt.c:299`
- `xsltParseTemplateContent` @ `xslt.c:5028`
- …（其余 5 帧省略）

**对齐到的 CodeQL finding**（最佳 2 条，按行距排序）:

- `cpp/mistyped-function-arguments` @ `fuzz.c:340` ↔ 崩溃帧 `xsltFuzzXslt@340`（差 0 行）
  - Calling [xsltFreeStylesheet](1): argument [<error expr>](2) of type [error](3) is incompatible with 
- `cpp/mistyped-function-arguments` @ `fuzz.c:339` ↔ 崩溃帧 `xsltFuzzXslt@340`（差 1 行）
  - Calling [xsltFreeTransformContext](1): argument [<error expr>](2) of type [error](3) is incompatible

---

## task 57551  [FILE]  安全类重合=0

- **崩溃**: AddressSanitizer: double-free
- **崩溃点**: `asan_malloc_linux.cpp:52` in `free`
- **CodeQL findings 总数**: 320

**崩溃调用链**（去重后）:

- `free` @ `asan_malloc_linux.cpp:52` ← 崩溃点
- `xmlHashDefaultDeallocator` @ `hash.c:378`
- `xmlHashFree` @ `hash.c:345`
- `xmlFreeParserCtxt` @ `parserInternals.c:1837`
- `xsltParseStylesheetImport` @ `imports.c:123`
- `xsltParseStylesheetTop` @ `xslt.c:6132`
- `xsltParseStylesheetProcess` @ `xslt.c:6463`
- `xsltParseStylesheetUser` @ `xslt.c:6671`
- `xsltFuzzXslt` @ `fuzz.c:312`
- `LLVMFuzzerTestOneInput` @ `xslt.c:18`
- `main` @ `FuzzerMain.cpp:20`
- `__interceptor_realloc` @ `asan_malloc_linux.cpp:85`
- `xmlFuzzRealloc` @ `fuzz.c:437`
- `xmlAddDefAttrs` @ `parser.c:1257`
- `xmlParseAttributeListDecl` @ `parser.c:6129`
- …（其余 4 帧省略）

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/function-in-block` @ `documents.c:67` ↔ 崩溃帧 `xsltDocDefaultLoaderFunc@94`（差 27 行）
  - Functions should be declared at file scope, not inside blocks.
- `cpp/function-in-block` @ `imports.c:167` ↔ 崩溃帧 `xsltParseStylesheetImport@123`（差 44 行）
  - Functions should be declared at file scope, not inside blocks.
- `cpp/function-in-block` @ `imports.c:69` ↔ 崩溃帧 `xsltParseStylesheetImport@123`（差 54 行）
  - Functions should be declared at file scope, not inside blocks.
- `cpp/function-in-block` @ `documents.c:287` ↔ 崩溃帧 `xsltDocDefaultLoaderFunc@94`（差 193 行）
  - Functions should be declared at file scope, not inside blocks.
- `cpp/function-in-block` @ `documents.c:362` ↔ 崩溃帧 `xsltDocDefaultLoaderFunc@94`（差 268 行）
  - Functions should be declared at file scope, not inside blocks.
- `cpp/unused-static-variable` @ `fuzz.c:34` ↔ 崩溃帧 `xsltFuzzXslt@312`（差 278 行）
  - Static variable tctxt is never read.
- `cpp/unused-static-variable` @ `fuzz.c:33` ↔ 崩溃帧 `xsltFuzzXslt@312`（差 279 行）
  - Static variable globalStyle is never read.
- `cpp/unused-static-variable` @ `fuzz.c:32` ↔ 崩溃帧 `xsltFuzzXslt@312`（差 280 行）
  - Static variable globalSec is never read.

---

## task 58287  [FILE]  安全类重合=0

- **崩溃**: AddressSanitizer: stack-buffer-overflow
- **崩溃点**: `pns.c:102` in `gen_rand_vector`
- **CodeQL findings 总数**: 532

**崩溃调用链**（去重后）:

- `gen_rand_vector` @ `pns.c:102` ← 崩溃点
- `pns_decode` @ `pns.c:269`
- `channel_pair_element` @ `syntax.c:807`
- `decode_cpe` @ `syntax.c:421`
- `raw_data_block` @ `syntax.c:467`
- `aac_frame_decode` @ `decoder.c:1000`
- `NeAACDecDecode` @ `decoder.c:828`
- `LLVMFuzzerTestOneInput` @ `fuzz_decode.c:63`
- `main` @ `FuzzerMain.cpp:20`
- `reconstruct_channel_pair` @ `specrec.c:1122`

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/commented-out-code` @ `specrec.c:1176` ↔ 崩溃帧 `reconstruct_channel_pair@1122`（差 54 行）
  - This comment appears to contain commented-out code.
- `cpp/commented-out-code` @ `specrec.c:1181` ↔ 崩溃帧 `reconstruct_channel_pair@1122`（差 59 行）
  - This comment appears to contain commented-out code.
- `cpp/commented-out-code` @ `decoder.c:937` ↔ 崩溃帧 `aac_frame_decode@1000`（差 63 行）
  - This comment appears to contain commented-out code.
- `cpp/commented-out-code` @ `specrec.c:1196` ↔ 崩溃帧 `reconstruct_channel_pair@1122`（差 74 行）
  - This comment appears to contain commented-out code.
- `cpp/commented-out-code` @ `specrec.c:1201` ↔ 崩溃帧 `reconstruct_channel_pair@1122`（差 79 行）
  - This comment appears to contain commented-out code.
- `cpp/unused-static-variable` @ `decoder.c:1111` ↔ 崩溃帧 `aac_frame_decode@1000`（差 111 行）
  - Static variable str is never read.
- `cpp/commented-out-code` @ `pns.c:254` ↔ 崩溃帧 `gen_rand_vector@102`（差 152 行）
  - This comment appears to contain commented-out code.
- `cpp/commented-out-code` @ `specrec.c:937` ↔ 崩溃帧 `reconstruct_channel_pair@1122`（差 185 行）
  - This comment appears to contain commented-out code.

---

## task 58364  [FILE]  安全类重合=0

- **崩溃**: ?
- **崩溃点**: `syntax.c:372` in `decode_sce_lfe`
- **CodeQL findings 总数**: 532

**崩溃调用链**（去重后）:

- `decode_sce_lfe` @ `syntax.c:372` ← 崩溃点
- `raw_data_block` @ `syntax.c:460`
- `aac_frame_decode` @ `decoder.c:1001`
- `NeAACDecDecode` @ `decoder.c:829`
- `LLVMFuzzerTestOneInput` @ `fuzz_decode.c:79`
- `main` @ `FuzzerMain.cpp:20`

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/commented-out-code` @ `decoder.c:938` ↔ 崩溃帧 `aac_frame_decode@1001`（差 63 行）
  - This comment appears to contain commented-out code.
- `cpp/unused-static-variable` @ `decoder.c:1112` ↔ 崩溃帧 `aac_frame_decode@1001`（差 111 行）
  - Static variable str is never read.
- `cpp/commented-out-code` @ `syntax.c:510` ↔ 崩溃帧 `decode_sce_lfe@372`（差 138 行）
  - This comment appears to contain commented-out code.
- `cpp/commented-out-code` @ `decoder.c:1195` ↔ 崩溃帧 `aac_frame_decode@1001`（差 194 行）
  - This comment appears to contain commented-out code.
- `cpp/poorly-documented-function` @ `syntax.c:174` ↔ 崩溃帧 `decode_sce_lfe@372`（差 198 行）
  - Poorly documented function: fewer than 2% comments for a function of 150 lines.
- `cpp/commented-out-code` @ `syntax.c:135` ↔ 崩溃帧 `decode_sce_lfe@372`（差 237 行）
  - This comment appears to contain commented-out code.
- `cpp/short-global-name` @ `decoder.c:122` ↔ 崩溃帧 `aac_frame_decode@1001`（差 879 行）
  - Poor global variable name 'mes'. Prefer longer, descriptive names for globals (eg. kMyGlobalConstant
- `cpp/comparison-with-wider-type` @ `syntax.c:1833` ↔ 崩溃帧 `decode_sce_lfe@372`（差 1461 行）
  - Comparison between [sfb](1) of type uint8_t and [... + ...](2) of wider type int.

---

## task 58452  [EXACT]  安全类重合=0

- **崩溃**: MemorySanitizer: use-of-uninitialized-value
- **崩溃点**: `lt_predict.c:154` in `real_to_int16`
- **CodeQL findings 总数**: 699

**崩溃调用链**（去重后）:

- `real_to_int16` @ `lt_predict.c:154` ← 崩溃点
- `lt_update_state` @ `lt_predict.c:196`
- `reconstruct_channel_pair` @ `specrec.c:1307`
- `channel_pair_element` @ `syntax.c:819`
- `decode_cpe` @ `syntax.c:433`
- `raw_data_block` @ `syntax.c:556`
- `aac_frame_decode` @ `decoder.c:1000`
- `NeAACDecDecode` @ `decoder.c:828`
- `LLVMFuzzerTestOneInput` @ `fuzz_decode.c:78`
- `main` @ `FuzzerMain.cpp:20`
- `ComplexMult` @ `common.h:314`
- `faad_imdct` @ `mdct.c:180`
- `imdct_long` @ `filtbank.c:130`
- `ifilter_bank` @ `filtbank.c:218`
- …（其余 7 帧省略）

**对齐到的 CodeQL finding**（最佳 4 条，按行距排序）:

- `cpp/mistyped-function-arguments` @ `fuzz_decode.c:78` ↔ 崩溃帧 `LLVMFuzzerTestOneInput@78`（差 0 行）
  - Calling [NeAACDecDecode](1): argument [<error expr>](2) of type [error](3) is incompatible with para
- `cpp/mistyped-function-arguments` @ `fuzz_decode.c:79` ↔ 崩溃帧 `LLVMFuzzerTestOneInput@78`（差 1 行）
  - Calling [NeAACDecDecode](1): argument [<error expr>](2) of type [error](3) is incompatible with para
- `cpp/mistyped-function-arguments` @ `fuzz_decode.c:74` ↔ 崩溃帧 `LLVMFuzzerTestOneInput@78`（差 4 行）
  - Calling [NeAACDecInit](1): argument [<error expr>](2) of type [error](3) is incompatible with parame
- `cpp/mistyped-function-arguments` @ `fuzz_decode.c:83` ↔ 崩溃帧 `LLVMFuzzerTestOneInput@78`（差 5 行）
  - Calling [free](1): argument [part1](2) of type [unsigned char *](3) is incompatible with parameter [

---

## task 59185  [FILE]  安全类重合=0

- **崩溃**: AddressSanitizer: global-buffer-overflow
- **崩溃点**: `sbr_hfadj.c:306` in `find_log2_E`
- **CodeQL findings 总数**: 351

**崩溃调用链**（去重后）:

- `find_log2_E` @ `sbr_hfadj.c:306` ← 崩溃点
- `calculate_gain` @ `sbr_hfadj.c:515`
- `hf_adjustment` @ `sbr_hfadj.c:84`
- `sbr_process_channel` @ `sbr_dec.c:370`
- `sbrDecodeCoupleFrame` @ `sbr_dec.c:486`
- `reconstruct_channel_pair` @ `specrec.c:1346`
- `channel_pair_element` @ `syntax.c:820`
- `decode_cpe` @ `syntax.c:434`
- `raw_data_block` @ `syntax.c:557`
- `aac_frame_decode` @ `decoder.c:1002`
- `NeAACDecDecode` @ `decoder.c:828`
- `LLVMFuzzerTestOneInput` @ `fuzz_decode.c:106`

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/commented-out-code` @ `sbr_dec.c:328` ↔ 崩溃帧 `sbr_process_channel@370`（差 42 行）
  - This comment appears to contain commented-out code.
- `cpp/commented-out-code` @ `fuzz_decode.c:45` ↔ 崩溃帧 `LLVMFuzzerTestOneInput@106`（差 61 行）
  - This comment appears to contain commented-out code.
- `cpp/commented-out-code` @ `decoder.c:939` ↔ 崩溃帧 `aac_frame_decode@1002`（差 63 行）
  - This comment appears to contain commented-out code.
- `cpp/comparison-with-wider-type` @ `sbr_hfadj.c:212` ↔ 崩溃帧 `find_log2_E@306`（差 94 行）
  - Comparison between [i](1) of type uint8_t and [... + ...](2) of wider type int.
- `cpp/unused-static-variable` @ `decoder.c:1122` ↔ 崩溃帧 `aac_frame_decode@1002`（差 120 行）
  - Static variable str is never read.
- `cpp/commented-out-code` @ `specrec.c:1206` ↔ 崩溃帧 `reconstruct_channel_pair@1346`（差 140 行）
  - This comment appears to contain commented-out code.
- `cpp/comparison-with-wider-type` @ `sbr_hfadj.c:161` ↔ 崩溃帧 `find_log2_E@306`（差 145 行）
  - Comparison between [i](1) of type uint8_t and [... + ...](2) of wider type int.
- `cpp/commented-out-code` @ `specrec.c:1201` ↔ 崩溃帧 `reconstruct_channel_pair@1346`（差 145 行）
  - This comment appears to contain commented-out code.

---

## task 60514  [EXACT]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-buffer-overflow
- **崩溃点**: `ddsi_typewrap.c:664` in `xt_valid_enum_values`
- **CodeQL findings 总数**: 3233

**崩溃调用链**（去重后）:

- `xt_valid_enum_values` @ `ddsi_typewrap.c:664` ← 崩溃点
- `xt_validate_impl` @ `ddsi_typewrap.c:894`
- `ddsi_xt_validate` @ `ddsi_typewrap.c:961`
- `ddsi_xt_type_add_typeobj` @ `ddsi_typewrap.c:1302`
- `ddsi_type_add_typeobj` @ `ddsi_typelib.c:464`
- `LLVMFuzzerTestOneInput` @ `fuzz_type_object.c:90`
- `main` @ `FuzzerMain.cpp:20`
- `malloc` @ `asan_malloc_linux.cpp:69`
- `ddsrt_malloc_s` @ `heap.c:20`
- `ddsrt_malloc` @ `heap.c:26`

**对齐到的 CodeQL finding**（最佳 1 条，按行距排序）:

- `cpp/unused-static-variable` @ `heap.c:25` ↔ 崩溃帧 `ddsrt_malloc_s@20`（差 5 行）
  - Static variable ofst is never read.

---

## task 60670  [FILE]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-use-after-free
- **崩溃点**: `cil_list.c:60` in `cil_list_destroy`
- **CodeQL findings 总数**: 1317

**崩溃调用链**（去重后）:

- `cil_list_destroy` @ `cil_list.c:60` ← 崩溃点
- `cil_destroy_classperms` @ `cil_build_ast.c:729`
- `cil_destroy_classperms_list` @ `cil_build_ast.c:800`
- `cil_destroy_classpermission` @ `cil_build_ast.c:858`
- `cil_destroy_args` @ `cil_build_ast.c:5500`
- `cil_destroy_data` @ `cil.c:728`
- `cil_list_item_destroy` @ `cil_list.c:93`
- `cil_destroy_call` @ `cil_build_ast.c:5464`
- `cil_tree_children_destroy` @ `cil_tree.c:208`
- `cil_tree_subtree_destroy` @ `cil_tree.c:192`
- `cil_tree_destroy` @ `cil_tree.c:185`
- `cil_db_destroy` @ `cil.c:467`
- …（其余 21 帧省略）

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/poorly-documented-function` @ `cil.c:701` ↔ 崩溃帧 `cil_destroy_data@728`（差 27 行）
  - Poorly documented function: fewer than 2% comments for a function of 321 lines.
- `cpp/long-switch` @ `cil_resolve_ast.c:3296` ↔ 崩溃帧 `cil_resolve_call@3080`（差 216 行）
  - Switch has at least one case that is too long: [CIL_STRING (31 lines)](1).
- `cpp/poorly-documented-function` @ `cil_resolve_ast.c:2745` ↔ 崩溃帧 `cil_resolve_call@3080`（差 335 行）
  - Poorly documented function: fewer than 2% comments for a function of 298 lines.
- `cpp/poorly-documented-function` @ `cil.c:1115` ↔ 崩溃帧 `cil_destroy_data@728`（差 387 行）
  - Poorly documented function: fewer than 2% comments for a function of 312 lines.
- `cpp/poorly-documented-function` @ `cil.c:231` ↔ 崩溃帧 `cil_destroy_data@728`（差 497 行）
  - Poorly documented function: fewer than 2% comments for a function of 171 lines.
- `cpp/poorly-documented-function` @ `cil_resolve_ast.c:3625` ↔ 崩溃帧 `cil_resolve_call@3080`（差 545 行）
  - Poorly documented function: fewer than 2% comments for a function of 289 lines.
- `cpp/complex-block` @ `cil_resolve_ast.c:3636` ↔ 崩溃帧 `cil_resolve_call@3080`（差 556 行）
  - Block with too many statements (5 complex statements in the block).
- `cpp/long-switch` @ `cil_resolve_ast.c:3636` ↔ 崩溃帧 `cil_resolve_call@3080`（差 556 行）
  - Switch has at least one case that is too long: [CIL_PASS_MISC3 (145 lines)](1).

---

## task 61235  [FUNC]  安全类重合=0

- **崩溃**: AddressSanitizer: SEGV
- **崩溃点**: `decNumber.c:6257` in `decUnitCompare`
- **CodeQL findings 总数**: 1250

**崩溃调用链**（去重后）:

- `decUnitCompare` @ `decNumber.c:6257` ← 崩溃点
- `decCompare` @ `decNumber.c:6209`
- `decCompareOp` @ `decNumber.c:6090`
- `decNumberCompare` @ `decNumber.c:858`
- `jvp_number_cmp` @ `jv.c:759`
- `jv_cmp` @ `jv_aux.c:568`
- `constant_fold` @ `parser.y:227`
- `gen_binop` @ `parser.y:266`
- `jq_parse` @ `parser.y:1027`
- `load_program` @ `linker.c:406`
- `jq_compile_args` @ `execute.c:1243`
- `jq_compile` @ `execute.c:1260`
- `LLVMFuzzerTestOneInput` @ `jq_fuzz_compile.c:17`
- `main` @ `FuzzerMain.cpp:20`

**对齐到的 CodeQL finding**（最佳 1 条，按行距排序）:

- `cpp/equality-on-floats` @ `jv.c:776` ↔ 崩溃帧 `jvp_number_cmp@759`（差 17 行）
  - Equality checks on floating point values can yield unexpected results.

---

## task 61789  [FILE]  安全类重合=0

- **崩溃**: UndefinedBehaviorSanitizer: undefined-behavior
- **崩溃点**: `ixheaacd_mps_calc_m1m2_tree_727x.c:710` in `ixheaacd_calc_m1m2_7272`
- **CodeQL findings 总数**: 1895

**崩溃调用链**（去重后）:

- `ixheaacd_calc_m1m2_7272` @ `ixheaacd_mps_calc_m1m2_tree_727x.c:710` ← 崩溃点
- `ixheaacd_apply_frame` @ `ixheaacd_mps_dec.c:1949`
- `ixheaacd_heaac_mps_apply` @ `ixheaacd_mps_dec.c:2094`
- `ixheaacd_dec_execute` @ `ixheaacd_api.c:3674`
- `ixheaacd_dec_api` @ `ixheaacd_api.c:982`
- `LLVMFuzzerTestOneInput` @ `xaac_dec_fuzzer.cpp:864`
- `main` @ `FuzzerMain.cpp:20`

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/poorly-documented-function` @ `ixheaacd_mps_dec.c:1986` ↔ 崩溃帧 `ixheaacd_apply_frame@1949`（差 37 行）
  - Poorly documented function: fewer than 2% comments for a function of 151 lines.
- `cpp/empty-block` @ `ixheaacd_mps_calc_m1m2_tree_727x.c:647` ↔ 崩溃帧 `ixheaacd_calc_m1m2_7272@710`（差 63 行）
  - Empty block without comment.
- `cpp/short-global-name` @ `ixheaacd_api.c:3592` ↔ 崩溃帧 `ixheaacd_dec_execute@3674`（差 82 行）
  - Poor global variable name 'j'. Prefer longer, descriptive names for globals (eg. kMyGlobalConstant, 
- `cpp/short-global-name` @ `ixheaacd_api.c:3592` ↔ 崩溃帧 `ixheaacd_dec_execute@3674`（差 82 行）
  - Poor global variable name 'i'. Prefer longer, descriptive names for globals (eg. kMyGlobalConstant, 
- `cpp/poorly-documented-function` @ `ixheaacd_mps_dec.c:1793` ↔ 崩溃帧 `ixheaacd_apply_frame@1949`（差 156 行）
  - Poorly documented function: fewer than 2% comments for a function of 192 lines.
- `cpp/poorly-documented-function` @ `ixheaacd_mps_calc_m1m2_tree_727x.c:452` ↔ 崩溃帧 `ixheaacd_calc_m1m2_7272@710`（差 258 行）
  - Poorly documented function: fewer than 2% comments for a function of 382 lines.
- `cpp/function-in-block` @ `ixheaacd_mps_dec.c:1503` ↔ 崩溃帧 `ixheaacd_apply_frame@1949`（差 446 行）
  - Functions should be declared at file scope, not inside blocks.
- `cpp/poorly-documented-function` @ `ixheaacd_mps_dec.c:1492` ↔ 崩溃帧 `ixheaacd_apply_frame@1949`（差 457 行）
  - Poorly documented function: fewer than 2% comments for a function of 225 lines.

---

## task 61816  [FILE]  安全类重合=0

- **崩溃**: AddressSanitizer: global-buffer-overflow
- **崩溃点**: `ixheaacd_mps_res_pns_js_thumb.c:65` in `ixheaacd_res_tns_decode_coeffs_32x16`
- **CodeQL findings 总数**: 1895

**崩溃调用链**（去重后）:

- `ixheaacd_res_tns_decode_coeffs_32x16` @ `ixheaacd_mps_res_pns_js_thumb.c:65` ← 崩溃点
- `ixheaacd_res_ctns_apply` @ `ixheaacd_mps_res_pns_js_thumb.c:104`
- `ixheaacd_parse_residual_data` @ `ixheaacd_mps_bitdec.c:573`
- `ixheaacd_parse_extension_frame` @ `ixheaacd_mps_bitdec.c:697`
- `ixheaacd_parse_frame` @ `ixheaacd_mps_bitdec.c:1129`
- `ixheaacd_heaac_mps_apply` @ `ixheaacd_mps_dec.c:2089`
- `ixheaacd_dec_execute` @ `ixheaacd_api.c:3674`
- `ixheaacd_dec_api` @ `ixheaacd_api.c:982`
- `LLVMFuzzerTestOneInput` @ `xaac_dec_fuzzer.cpp:864`
- `ExecuteFilesOnyByOne` @ `aflpp_driver.c:255`
- `main` @ `aflpp_driver.c:300`

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/poorly-documented-function` @ `ixheaacd_mps_bitdec.c:606` ↔ 崩溃帧 `ixheaacd_parse_residual_data@573`（差 33 行）
  - Poorly documented function: fewer than 2% comments for a function of 289 lines.
- `cpp/unused-static-variable` @ `ixheaacd_mps_res_pns_js_thumb.c:31` ↔ 崩溃帧 `ixheaacd_res_tns_decode_coeffs_32x16@65`（差 34 行）
  - Static variable WORD16 is never read.
- `cpp/short-global-name` @ `ixheaacd_api.c:3592` ↔ 崩溃帧 `ixheaacd_dec_execute@3674`（差 82 行）
  - Poor global variable name 'j'. Prefer longer, descriptive names for globals (eg. kMyGlobalConstant, 
- `cpp/short-global-name` @ `ixheaacd_api.c:3592` ↔ 崩溃帧 `ixheaacd_dec_execute@3674`（差 82 行）
  - Poor global variable name 'i'. Prefer longer, descriptive names for globals (eg. kMyGlobalConstant, 
- `cpp/poorly-documented-function` @ `ixheaacd_mps_dec.c:1986` ↔ 崩溃帧 `ixheaacd_heaac_mps_apply@2089`（差 103 行）
  - Poorly documented function: fewer than 2% comments for a function of 151 lines.
- `cpp/long-switch` @ `ixheaacd_mps_bitdec.c:695` ↔ 崩溃帧 `ixheaacd_parse_residual_data@573`（差 122 行）
  - Switch has at least one case that is too long: [1 (163 lines)](1).
- `cpp/poorly-documented-function` @ `ixheaacd_mps_dec.c:1793` ↔ 崩溃帧 `ixheaacd_heaac_mps_apply@2089`（差 296 行）
  - Poorly documented function: fewer than 2% comments for a function of 192 lines.
- `cpp/poorly-documented-function` @ `ixheaacd_mps_bitdec.c:896` ↔ 崩溃帧 `ixheaacd_parse_residual_data@573`（差 323 行）
  - Poorly documented function: fewer than 2% comments for a function of 250 lines.

---

## task 61825  [FILE]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-buffer-overflow
- **崩溃点**: `ixheaace_api.c:3252` in `iusace_process`
- **CodeQL findings 总数**: 1895

**崩溃调用链**（去重后）:

- `iusace_process` @ `ixheaace_api.c:3252` ← 崩溃点
- `ixheaace_process` @ `ixheaace_api.c:3580`
- `LLVMFuzzerTestOneInput` @ `xaac_enc_fuzzer.cpp:407`
- `main` @ `FuzzerMain.cpp:20`
- `posix_memalign` @ `asan_malloc_linux.cpp:145`
- `ixheaace_alloc_and_assign_mem` @ `ixheaace_api.c:1422`
- `ixheaace_allocate` @ `ixheaace_api.c:3365`
- `ixheaace_create` @ `ixheaace_api.c:3558`

**对齐到的 CodeQL finding**（最佳 7 条，按行距排序）:

- `cpp/poorly-documented-function` @ `ixheaace_api.c:3373` ↔ 崩溃帧 `iusace_process@3252`（差 121 行）
  - Poorly documented function: fewer than 2% comments for a function of 181 lines.
- `cpp/unused-static-variable` @ `xaac_enc_fuzzer.cpp:49` ↔ 崩溃帧 `LLVMFuzzerTestOneInput@407`（差 358 行）
  - Static variable ixheaace_read_drc_config_params is never read.
- `cpp/memset-may-be-deleted` @ `ixheaace_api.c:2861` ↔ 崩溃帧 `iusace_process@3252`（差 391 行）
  - Call to memset may be deleted by the compiler.
- `cpp/poorly-documented-function` @ `ixheaace_api.c:2381` ↔ 崩溃帧 `iusace_process@3252`（差 871 行）
  - Poorly documented function: fewer than 2% comments for a function of 357 lines.
- `cpp/poorly-documented-function` @ `ixheaace_api.c:1675` ↔ 崩溃帧 `iusace_process@3252`（差 1577 行）
  - Poorly documented function: fewer than 2% comments for a function of 282 lines.
- `cpp/poorly-documented-function` @ `ixheaace_api.c:1410` ↔ 崩溃帧 `iusace_process@3252`（差 1842 行）
  - Poorly documented function: fewer than 2% comments for a function of 265 lines.
- `cpp/poorly-documented-function` @ `ixheaace_api.c:768` ↔ 崩溃帧 `iusace_process@3252`（差 2484 行）
  - Poorly documented function: fewer than 2% comments for a function of 355 lines.

---

## task 61998  [FILE]  安全类重合=0

- **崩溃**: AddressSanitizer: global-buffer-overflow
- **崩溃点**: `ixheaace_fd_qc_adjthr.c:1135` in `iusace_calc_sfb_dist`
- **CodeQL findings 总数**: 1897

**崩溃调用链**（去重后）:

- `iusace_calc_sfb_dist` @ `ixheaace_fd_qc_adjthr.c:1135` ← 崩溃点
- `iusace_improve_scf` @ `ixheaace_fd_qc_adjthr.c:1219`
- `iusace_estimate_scfs_chan` @ `ixheaace_fd_qc_adjthr.c:1629`
- `iusace_quantize_spec` @ `ixheaace_fd_quant.c:520`
- `iusace_fd_encode` @ `ixheaace_fd_enc.c:96`
- `ixheaace_usac_encode` @ `iusace_enc_main.c:1288`
- `iusace_process` @ `ixheaace_api.c:3244`
- `ixheaace_process` @ `ixheaace_api.c:3581`
- `LLVMFuzzerTestOneInput` @ `xaac_enc_fuzzer.cpp:408`
- `main` @ `FuzzerMain.cpp:20`

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/poorly-documented-function` @ `ixheaace_fd_quant.c:443` ↔ 崩溃帧 `iusace_quantize_spec@520`（差 77 行）
  - Poorly documented function: fewer than 2% comments for a function of 222 lines.
- `cpp/poorly-documented-function` @ `ixheaace_fd_qc_adjthr.c:1241` ↔ 崩溃帧 `iusace_calc_sfb_dist@1135`（差 106 行）
  - Poorly documented function: fewer than 2% comments for a function of 167 lines.
- `cpp/poorly-documented-function` @ `ixheaace_api.c:3374` ↔ 崩溃帧 `iusace_process@3244`（差 130 行）
  - Poorly documented function: fewer than 2% comments for a function of 181 lines.
- `cpp/loop-variable-changed` @ `iusace_enc_main.c:1157` ↔ 崩溃帧 `ixheaace_usac_encode@1288`（差 131 行）
  - Loop counters should not be modified in the body of the [loop](1).
- `cpp/poorly-documented-function` @ `ixheaace_fd_qc_adjthr.c:1409` ↔ 崩溃帧 `iusace_calc_sfb_dist@1135`（差 274 行）
  - Poorly documented function: fewer than 2% comments for a function of 140 lines.
- `cpp/comparison-with-wider-type` @ `iusace_enc_main.c:990` ↔ 崩溃帧 `ixheaace_usac_encode@1288`（差 298 行）
  - Comparison between [elem_idx](1) of type WORD8 and [elem_idx_max](2) of wider type WORD32.
- `cpp/poorly-documented-function` @ `iusace_enc_main.c:932` ↔ 崩溃帧 `ixheaace_usac_encode@1288`（差 356 行）
  - Poorly documented function: fewer than 2% comments for a function of 407 lines.
- `cpp/unused-static-variable` @ `xaac_enc_fuzzer.cpp:49` ↔ 崩溃帧 `LLVMFuzzerTestOneInput@408`（差 359 行）
  - Static variable ixheaace_read_drc_config_params is never read.

---

## task 62183  [FUNC]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-buffer-overflow
- **崩溃点**: `ixheaace_api.c:3253` in `iusace_process`
- **CodeQL findings 总数**: 2873

**崩溃调用链**（去重后）:

- `iusace_process` @ `ixheaace_api.c:3253` ← 崩溃点
- `ixheaace_process` @ `ixheaace_api.c:3581`
- `LLVMFuzzerTestOneInput` @ `xaac_enc_fuzzer.cpp:408`
- `main` @ `FuzzerMain.cpp:20`
- `posix_memalign` @ `asan_malloc_linux.cpp:145`
- `ixheaace_alloc_and_assign_mem` @ `ixheaace_api.c:1422`
- `ixheaace_allocate` @ `ixheaace_api.c:3366`
- `ixheaace_create` @ `ixheaace_api.c:3559`

**对齐到的 CodeQL finding**（最佳 1 条，按行距排序）:

- `cpp/mistyped-function-arguments` @ `ixheaace_api.c:3235` ↔ 崩溃帧 `iusace_process@3253`（差 18 行）
  - Calling [iusace_create_bit_buffer](1): argument [access to array](2) of type [error](3) is incompati

---

## task 62261  [FILE]  安全类重合=0

- **崩溃**: AddressSanitizer: global-buffer-overflow
- **崩溃点**: `ixheaace_fd_qc_adjthr.c:982` in `iusace_quantize_lines`
- **CodeQL findings 总数**: 1897

**崩溃调用链**（去重后）:

- `iusace_quantize_lines` @ `ixheaace_fd_qc_adjthr.c:982` ← 崩溃点
- `iusace_quantize_spec` @ `ixheaace_fd_quant.c:547`
- `iusace_fd_encode` @ `ixheaace_fd_enc.c:96`
- `ixheaace_usac_encode` @ `iusace_enc_main.c:1288`
- `iusace_process` @ `ixheaace_api.c:3244`
- `ixheaace_process` @ `ixheaace_api.c:3581`
- `LLVMFuzzerTestOneInput` @ `xaac_enc_fuzzer.cpp:408`
- `main` @ `FuzzerMain.cpp:20`

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/poorly-documented-function` @ `ixheaace_fd_quant.c:443` ↔ 崩溃帧 `iusace_quantize_spec@547`（差 104 行）
  - Poorly documented function: fewer than 2% comments for a function of 222 lines.
- `cpp/poorly-documented-function` @ `ixheaace_api.c:3374` ↔ 崩溃帧 `iusace_process@3244`（差 130 行）
  - Poorly documented function: fewer than 2% comments for a function of 181 lines.
- `cpp/loop-variable-changed` @ `iusace_enc_main.c:1157` ↔ 崩溃帧 `ixheaace_usac_encode@1288`（差 131 行）
  - Loop counters should not be modified in the body of the [loop](1).
- `cpp/poorly-documented-function` @ `ixheaace_fd_qc_adjthr.c:1241` ↔ 崩溃帧 `iusace_quantize_lines@982`（差 259 行）
  - Poorly documented function: fewer than 2% comments for a function of 167 lines.
- `cpp/comparison-with-wider-type` @ `iusace_enc_main.c:990` ↔ 崩溃帧 `ixheaace_usac_encode@1288`（差 298 行）
  - Comparison between [elem_idx](1) of type WORD8 and [elem_idx_max](2) of wider type WORD32.
- `cpp/poorly-documented-function` @ `ixheaace_fd_qc_adjthr.c:668` ↔ 崩溃帧 `iusace_quantize_lines@982`（差 314 行）
  - Poorly documented function: fewer than 2% comments for a function of 121 lines.
- `cpp/poorly-documented-function` @ `iusace_enc_main.c:932` ↔ 崩溃帧 `ixheaace_usac_encode@1288`（差 356 行）
  - Poorly documented function: fewer than 2% comments for a function of 407 lines.
- `cpp/unused-static-variable` @ `xaac_enc_fuzzer.cpp:49` ↔ 崩溃帧 `LLVMFuzzerTestOneInput@408`（差 359 行）
  - Static variable ixheaace_read_drc_config_params is never read.

---

## task 62274  [FUNC]  安全类重合=0

- **崩溃**: UndefinedBehaviorSanitizer: undefined-behavior
- **崩溃点**: `ixheaacd_mps_bitdec.c:580` in `ixheaacd_parse_residual_data`
- **CodeQL findings 总数**: 2873

**崩溃调用链**（去重后）:

- `ixheaacd_parse_residual_data` @ `ixheaacd_mps_bitdec.c:580` ← 崩溃点
- `ixheaacd_parse_extension_frame` @ `ixheaacd_mps_bitdec.c:731`
- `ixheaacd_parse_frame` @ `ixheaacd_mps_bitdec.c:1211`
- `ixheaacd_heaac_mps_apply` @ `ixheaacd_mps_dec.c:2089`
- `ixheaacd_dec_execute` @ `ixheaacd_api.c:3674`
- `ixheaacd_dec_api` @ `ixheaacd_api.c:982`
- `LLVMFuzzerTestOneInput` @ `xaac_dec_fuzzer.cpp:864`
- `main` @ `FuzzerMain.cpp:20`

**对齐到的 CodeQL finding**（最佳 1 条，按行距排序）:

- `cpp/function-in-block` @ `ixheaacd_mps_bitdec.c:568` ↔ 崩溃帧 `ixheaacd_parse_residual_data@580`（差 12 行）
  - Functions should be declared at file scope, not inside blocks.

---

## task 62388  [FILE]  安全类重合=0

- **崩溃**: MemorySanitizer: use-of-uninitialized-value
- **崩溃点**: `impd_drc_selection_process_drcset_selection.c:838` in `impd_drc_set_preselection`
- **CodeQL findings 总数**: 1896

**崩溃调用链**（去重后）:

- `impd_drc_set_preselection` @ `impd_drc_selection_process_drcset_selection.c:838` ← 崩溃点
- `impd_select_drc_set` @ `impd_drc_selection_process_drcset_selection.c:1418`
- `impd_drc_uni_sel_proc_process` @ `impd_drc_selection_process.c:137`
- `impd_drc_init` @ `impd_drc_init.c:477`
- `ia_drc_dec_api` @ `impd_drc_api.c:178`
- `Codec::configMPEGDDrc()` @ `xaac_dec_fuzzer.cpp:613`
- `LLVMFuzzerTestOneInput` @ `xaac_dec_fuzzer.cpp:859`
- `main` @ `FuzzerMain.cpp:20`

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/long-switch` @ `impd_drc_api.c:125` ↔ 崩溃帧 `ia_drc_dec_api@178`（差 53 行）
  - Switch has at least one case that is too long: [3 (101 lines)](1). Switch has at least one case tha
- `cpp/poorly-documented-function` @ `impd_drc_selection_process.c:71` ↔ 崩溃帧 `impd_drc_uni_sel_proc_process@137`（差 66 行）
  - Poorly documented function: fewer than 2% comments for a function of 180 lines.
- `cpp/poorly-documented-function` @ `impd_drc_api.c:100` ↔ 崩溃帧 `ia_drc_dec_api@178`（差 78 行）
  - Poorly documented function: fewer than 2% comments for a function of 363 lines.
- `cpp/poorly-documented-function` @ `impd_drc_init.c:382` ↔ 崩溃帧 `impd_drc_init@477`（差 95 行）
  - Poorly documented function: fewer than 2% comments for a function of 207 lines.
- `cpp/poorly-documented-function` @ `impd_drc_selection_process.c:252` ↔ 崩溃帧 `impd_drc_uni_sel_proc_process@137`（差 115 行）
  - Poorly documented function: fewer than 2% comments for a function of 104 lines.
- `cpp/long-switch` @ `impd_drc_selection_process.c:260` ↔ 崩溃帧 `impd_drc_uni_sel_proc_process@137`（差 123 行）
  - Switch has at least one case that is too long: [1 (37 lines)](1). Switch has at least one case that
- `cpp/complex-block` @ `impd_drc_api.c:43` ↔ 崩溃帧 `ia_drc_dec_api@178`（差 135 行）
  - Block with too many statements (4 complex statements in the block).
- `cpp/poorly-documented-function` @ `impd_drc_api.c:43` ↔ 崩溃帧 `ia_drc_dec_api@178`（差 135 行）
  - Poorly documented function: fewer than 2% comments for a function of 159 lines.

---

## task 62707  [FUNC]  安全类重合=0

- **崩溃**: UndefinedBehaviorSanitizer: undefined-behavior
- **崩溃点**: `ixheaacd_mps_res_pns_js_thumb.c:42` in `ixheaacd_res_get_maximum_tns_bands`
- **CodeQL findings 总数**: 1896

**崩溃调用链**（去重后）:

- `ixheaacd_res_get_maximum_tns_bands` @ `ixheaacd_mps_res_pns_js_thumb.c:42` ← 崩溃点
- `ixheaacd_res_ctns_apply` @ `ixheaacd_mps_res_pns_js_thumb.c:91`
- `ixheaacd_parse_residual_data` @ `ixheaacd_mps_bitdec.c:603`
- `ixheaacd_parse_extension_frame` @ `ixheaacd_mps_bitdec.c:735`
- `ixheaacd_parse_frame` @ `ixheaacd_mps_bitdec.c:1215`
- `ixheaacd_heaac_mps_apply` @ `ixheaacd_mps_dec.c:2089`
- `ixheaacd_dec_execute` @ `ixheaacd_api.c:3674`
- `ixheaacd_dec_api` @ `ixheaacd_api.c:982`
- `LLVMFuzzerTestOneInput` @ `xaac_dec_fuzzer.cpp:865`
- `main` @ `FuzzerMain.cpp:20`

**对齐到的 CodeQL finding**（最佳 1 条，按行距排序）:

- `cpp/unused-static-variable` @ `ixheaacd_mps_res_pns_js_thumb.c:31` ↔ 崩溃帧 `ixheaacd_res_get_maximum_tns_bands@42`（差 11 行）
  - Static variable WORD16 is never read.

---

## task 62886  [FILE]  安全类重合=0

- **崩溃**: AddressSanitizer: SEGV
- **崩溃点**: `dict.c:527` in `xmlDictFindEntry`
- **CodeQL findings 总数**: 1845

**崩溃调用链**（去重后）:

- `xmlDictFindEntry` @ `dict.c:527` ← 崩溃点
- `xmlDictLookupInternal` @ `dict.c:692`
- `xmlDictLookup` @ `dict.c:795`
- `xmlNewDocNode` @ `tree.c:2282`
- `xmlNewDocRawNode` @ `tree.c:2352`
- `exsltStrSplitFunction` @ `strings.c:208`
- `xmlXPathCompOpEval` @ `xpath.c:12321`
- `xmlXPathRunEval` @ `xpath.c:13053`
- `xmlXPathCompiledEvalInternal` @ `xpath.c:13434`
- `xmlXPathCompiledEval` @ `xpath.c:13480`
- `xsltFuzzXPath` @ `fuzz.c:207`
- `LLVMFuzzerTestOneInput` @ `xpath.c:17`
- `ExecuteFilesOnyByOne` @ `aflpp_driver.c:255`
- `main` @ `aflpp_driver.c:300`

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/unused-static-variable` @ `dict.c:875` ↔ 崩溃帧 `xmlDictFindEntry@527`（差 348 行）
  - Static variable xmlRngMutex is never read.
- `cpp/commented-out-code` @ `xpath.c:12671` ↔ 崩溃帧 `xmlXPathCompOpEval@12321`（差 350 行）
  - This comment appears to contain commented-out code.
- `cpp/unused-static-variable` @ `dict.c:78` ↔ 崩溃帧 `xmlDictFindEntry@527`（差 449 行）
  - Static variable xmlDictMutex is never read.
- `cpp/fixme-comment` @ `tree.c:2831` ↔ 崩溃帧 `xmlNewDocNode@2282`（差 549 行）
  - FIXME comment: tree->ns should be updated as in xmlStaticCopyNode().
- `cpp/empty-if` @ `tree.c:3210` ↔ 崩溃帧 `xmlNewDocNode@2282`（差 928 行）
  - If-statement with an empty then-branch and no else-branch.
- `cpp/empty-block` @ `tree.c:3211` ↔ 崩溃帧 `xmlNewDocNode@2282`（差 929 行）
  - Empty block without comment.
- `cpp/trivial-switch` @ `tree.c:3893` ↔ 崩溃帧 `xmlNewDocNode@2282`（差 1611 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.
- `cpp/commented-out-code` @ `tree.c:4006` ↔ 崩溃帧 `xmlNewDocNode@2282`（差 1724 行）
  - This comment appears to contain commented-out code.

---

## task 62911  [FILE]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-buffer-overflow
- **崩溃点**: `sanitizer_common_interceptors.inc:860` in `bcmp`
- **CodeQL findings 总数**: 1845

**崩溃调用链**（去重后）:

- `bcmp` @ `sanitizer_common_interceptors.inc:906`
- `xmlDictFindEntry` @ `dict.c:541`
- `xmlDictLookupInternal` @ `dict.c:678`
- `xmlDictLookup` @ `dict.c:795`
- `htmlParseNameComplex` @ `HTMLparser.c:2686`
- `htmlParseName` @ `HTMLparser.c:2633`
- `htmlParseEntityRef` @ `HTMLparser.c:2866`
- `htmlParseReference` @ `HTMLparser.c:4174`
- `htmlParseTryOrFinish` @ `HTMLparser.c:5832`
- `htmlParseChunk` @ `HTMLparser.c:5924`
- `LLVMFuzzerTestOneInput` @ `html.c:83`
- `ExecuteFilesOnyByOne` @ `aflpp_driver.c:255`
- `main` @ `aflpp_driver.c:300`
- `__interceptor_malloc` @ `asan_malloc_linux.cpp:69`
- `xmlFuzzMalloc` @ `fuzz.c:84`
- …（其余 5 帧省略）

**对齐到的 CodeQL finding**（最佳 4 条，按行距排序）:

- `cpp/unused-static-variable` @ `dict.c:875` ↔ 崩溃帧 `xmlDictFindEntry@541`（差 334 行）
  - Static variable xmlRngMutex is never read.
- `cpp/unused-static-variable` @ `dict.c:78` ↔ 崩溃帧 `xmlDictFindEntry@541`（差 463 行）
  - Static variable xmlDictMutex is never read.
- `cpp/commented-out-code` @ `HTMLparser.c:4186` ↔ 崩溃帧 `htmlParseNameComplex@2686`（差 1500 行）
  - This comment appears to contain commented-out code.
- `cpp/fixme-comment` @ `HTMLparser.c:5747` ↔ 崩溃帧 `htmlParseNameComplex@2686`（差 3061 行）
  - FIXME comment: htmlParseScript checks for additional \\[...\\]

---

## task 62996  [FILE]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-use-after-free
- **崩溃点**: `tree.c:4204` in `xmlStaticCopyNode`
- **CodeQL findings 总数**: 1845

**崩溃调用链**（去重后）:

- `xmlStaticCopyNode` @ `tree.c:4204` ← 崩溃点
- `xmlDocCopyNode` @ `tree.c:4377`
- `xmlParseReference` @ `parser.c:7502`
- `xmlParseTryOrFinish` @ `parser.c:11781`
- `xmlParseChunk` @ `parser.c:12095`
- `xmlTextReaderPushData` @ `xmlreader.c:761`
- `xmlTextReaderDoExpand` @ `xmlreader.c:1092`
- `xmlTextReaderExpand` @ `xmlreader.c:1508`
- `xmlTextReaderRead` @ `xmlreader.c:1372`
- `LLVMFuzzerTestOneInput` @ `xml.c:106`
- `main` @ `FuzzerMain.cpp:20`
- `free` @ `asan_malloc_linux.cpp:52`
- `xmlFreeNs` @ `tree.c:821`
- `xmlFreeNsList` @ `tree.c:838`
- `xmlTextReaderFreeNode` @ `xmlreader.c:423`
- …（其余 9 帧省略）

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/trivial-switch` @ `tree.c:4104` ↔ 崩溃帧 `xmlStaticCopyNode@4204`（差 100 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.
- `cpp/commented-out-code` @ `tree.c:4006` ↔ 崩溃帧 `xmlStaticCopyNode@4204`（差 198 行）
  - This comment appears to contain commented-out code.
- `cpp/trivial-switch` @ `parser.c:7759` ↔ 崩溃帧 `xmlParseReference@7502`（差 257 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.
- `cpp/trivial-switch` @ `tree.c:3893` ↔ 崩溃帧 `xmlStaticCopyNode@4204`（差 311 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.
- `cpp/commented-out-code` @ `parser.c:7904` ↔ 崩溃帧 `xmlParseReference@7502`（差 402 行）
  - This comment appears to contain commented-out code.
- `cpp/trivial-switch` @ `parser.c:7950` ↔ 崩溃帧 `xmlParseReference@7502`（差 448 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.
- `cpp/poorly-documented-function` @ `parser.c:6852` ↔ 崩溃帧 `xmlParseReference@7502`（差 650 行）
  - Poorly documented function: fewer than 2% comments for a function of 121 lines.
- `cpp/empty-block` @ `tree.c:3211` ↔ 崩溃帧 `xmlStaticCopyNode@4204`（差 993 行）
  - Empty block without comment.

---

## task 63157  [FILE]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-use-after-free
- **崩溃点**: `error.c:210` in `xmlParserPrintFileContextInternal`
- **CodeQL findings 总数**: 1845

**崩溃调用链**（去重后）:

- `xmlParserPrintFileContextInternal` @ `error.c:210` ← 崩溃点
- `xmlReportError` @ `error.c:420`
- `xmlLoadEntityContent` @ `parser.c:8277`
- `xmlStringDecodeEntitiesInt` @ `parser.c:2925`
- `xmlParseEntityValue` @ `parser.c:4026`
- `xmlParseEntityDecl` @ `parser.c:5596`
- `xmlParseMarkupDecl` @ `parser.c:7022`
- `xmlParseInternalSubset` @ `parser.c:8554`
- `xmlParseTryOrFinish` @ `parser.c:12114`
- `xmlParseChunk` @ `parser.c:12204`
- `xmlTextReaderPushData` @ `xmlreader.c:761`
- `xmlTextReaderRead` @ `xmlreader.c:1180`
- `LLVMFuzzerTestOneInput` @ `xml.c:106`
- `main` @ `FuzzerMain.cpp:20`
- `__interceptor_realloc` @ `asan_malloc_linux.cpp:85`
- …（其余 13 帧省略）

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/poorly-documented-function` @ `error.c:259` ↔ 崩溃帧 `xmlParserPrintFileContextInternal@210`（差 49 行）
  - Poorly documented function: fewer than 2% comments for a function of 184 lines.
- `cpp/trivial-switch` @ `error.c:320` ↔ 崩溃帧 `xmlParserPrintFileContextInternal@210`（差 110 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.
- `cpp/dead-code-goto` @ `error.c:323` ↔ 崩溃帧 `xmlParserPrintFileContextInternal@210`（差 113 行）
  - This statement makes [ExprStmt](1) unreachable.
- `cpp/dead-code-goto` @ `error.c:326` ↔ 崩溃帧 `xmlParserPrintFileContextInternal@210`（差 116 行）
  - This statement makes [ExprStmt](1) unreachable.
- `cpp/dead-code-goto` @ `error.c:330` ↔ 崩溃帧 `xmlParserPrintFileContextInternal@210`（差 120 行）
  - This statement makes [ExprStmt](1) unreachable.
- `cpp/dead-code-goto` @ `error.c:333` ↔ 崩溃帧 `xmlParserPrintFileContextInternal@210`（差 123 行）
  - This statement makes [ExprStmt](1) unreachable.
- `cpp/dead-code-goto` @ `error.c:336` ↔ 崩溃帧 `xmlParserPrintFileContextInternal@210`（差 126 行）
  - This statement makes [ExprStmt](1) unreachable.
- `cpp/dead-code-goto` @ `error.c:339` ↔ 崩溃帧 `xmlParserPrintFileContextInternal@210`（差 129 行）
  - This statement makes [ExprStmt](1) unreachable.

---

## task 63163  [FUNC]  安全类重合=3

- **崩溃**: AddressSanitizer: heap-buffer-overflow
- **崩溃点**: `asan_interceptors_memintrinsics.cpp:22` in `__asan_memcpy`
- **CodeQL findings 总数**: 1521

**崩溃调用链**（去重后）:

- `__asan_memcpy` @ `asan_interceptors_memintrinsics.cpp:22` ← 崩溃点
- `iasecc_parse_get_tlv` @ `iasecc-sdo.c:433`
- `iasecc_parse_docp` @ `iasecc-sdo.c:589`
- `iasecc_sdo_parse_data` @ `iasecc-sdo.c:661`
- `iasecc_sdo_parse` @ `iasecc-sdo.c:769`
- `iasecc_sdo_get_tagged_data` @ `card-iasecc.c:2943`
- `iasecc_sdo_get_data` @ `card-iasecc.c:2960`
- `iasecc_pin_get_policy` @ `card-iasecc.c:2162`
- `iasecc_pin_get_info` @ `card-iasecc.c:2234`
- `iasecc_pin_cmd` @ `card-iasecc.c:2555`
- `sc_pin_cmd` @ `sec.c:212`
- `sc_pkcs15emu_din_66291_init` @ `pkcs15-din-66291.c:71`
- `sc_pkcs15emu_din_66291_init_ex` @ `pkcs15-din-66291.c:255`
- `sc_pkcs15_bind_synthetic` @ `pkcs15-syn.c:141`
- `sc_pkcs15_bind` @ `pkcs15.c:1351`
- …（其余 5 帧省略）

**对齐到的 CodeQL finding**（最佳 3 条，按行距排序）:

- `cpp/trivial-switch` @ `sec.c:218` ↔ 崩溃帧 `sc_pin_cmd@212`（差 6 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.
- `cpp/fixme-comment` @ `pkcs15-syn.c:152` ↔ 崩溃帧 `sc_pkcs15_bind_synthetic@141`（差 11 行）
  - FIXME comment: rename to enabled_emulators
- `cpp/dead-code-goto` @ `sec.c:227` ↔ 崩溃帧 `sc_pin_cmd@212`（差 15 行）
  - This statement makes [if (...) ...](1) unreachable.

**崩溃链文件上的其他安全类 finding**:
- `cpp/use-after-free` [SEC] @ `pkcs15-syn.c:518` — Memory may have been previously freed by [call to free](1).
- `cpp/use-after-free` [SEC] @ `pkcs15-syn.c:523` — Memory may have been previously freed by [call to free](1). Memory may have been
- `cpp/use-after-free` [SEC] @ `pkcs15-syn.c:525` — Memory may have been previously freed by [call to free](1). Memory may have been

---

## task 63314  [FUNC]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-buffer-overflow
- **崩溃点**: `jcdctmgr.c:401` in `convsamp`
- **CodeQL findings 总数**: 346

**崩溃调用链**（去重后）:

- `convsamp` @ `jcdctmgr.c:401` ← 崩溃点
- `forward_DCT` @ `jcdctmgr.c:522`
- `compress_data` @ `jccoefct.c:177`
- `jpeg_write_raw_data` @ `jcapistd.c:177`
- `UltraHdrEncFuzzer::process()` @ `ultrahdr_enc_fuzzer.cpp:235`
- `LLVMFuzzerTestOneInput` @ `ultrahdr_enc_fuzzer.cpp:327`
- `ExecuteFilesOnyByOne` @ `aflpp_driver.c:255`
- `main` @ `aflpp_driver.c:300`

**对齐到的 CodeQL finding**（最佳 1 条，按行距排序）:

- `cpp/commented-out-code` @ `ultrahdr_enc_fuzzer.cpp:218` ↔ 崩溃帧 `UltraHdrEncFuzzer::process()@235`（差 17 行）
  - This comment appears to contain commented-out code.

---

## task 63564  [FILE]  安全类重合=0

- **崩溃**: UndefinedBehaviorSanitizer: undefined-behavior
- **崩溃点**: `ixheaacd_mps_smoothing.c:678` in `ixheaacd_smooth_m1m2`
- **CodeQL findings 总数**: 1896

**崩溃调用链**（去重后）:

- `ixheaacd_smooth_m1m2` @ `ixheaacd_mps_smoothing.c:678` ← 崩溃点
- `ixheaacd_apply_frame` @ `ixheaacd_mps_dec.c:1951`
- `ixheaacd_heaac_mps_apply` @ `ixheaacd_mps_dec.c:2094`
- `ixheaacd_dec_execute` @ `ixheaacd_api.c:3674`
- `ixheaacd_dec_api` @ `ixheaacd_api.c:982`
- `LLVMFuzzerTestOneInput` @ `xaac_dec_fuzzer.cpp:864`
- `main` @ `FuzzerMain.cpp:20`

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/poorly-documented-function` @ `ixheaacd_mps_dec.c:1986` ↔ 崩溃帧 `ixheaacd_apply_frame@1951`（差 35 行）
  - Poorly documented function: fewer than 2% comments for a function of 151 lines.
- `cpp/short-global-name` @ `ixheaacd_api.c:3592` ↔ 崩溃帧 `ixheaacd_dec_execute@3674`（差 82 行）
  - Poor global variable name 'j'. Prefer longer, descriptive names for globals (eg. kMyGlobalConstant, 
- `cpp/short-global-name` @ `ixheaacd_api.c:3592` ↔ 崩溃帧 `ixheaacd_dec_execute@3674`（差 82 行）
  - Poor global variable name 'i'. Prefer longer, descriptive names for globals (eg. kMyGlobalConstant, 
- `cpp/poorly-documented-function` @ `ixheaacd_mps_dec.c:1793` ↔ 崩溃帧 `ixheaacd_apply_frame@1951`（差 158 行）
  - Poorly documented function: fewer than 2% comments for a function of 192 lines.
- `cpp/poorly-documented-function` @ `ixheaacd_mps_smoothing.c:255` ↔ 崩溃帧 `ixheaacd_smooth_m1m2@678`（差 423 行）
  - Poorly documented function: fewer than 2% comments for a function of 469 lines.
- `cpp/function-in-block` @ `ixheaacd_mps_dec.c:1503` ↔ 崩溃帧 `ixheaacd_apply_frame@1951`（差 448 行）
  - Functions should be declared at file scope, not inside blocks.
- `cpp/poorly-documented-function` @ `ixheaacd_mps_dec.c:1492` ↔ 崩溃帧 `ixheaacd_apply_frame@1951`（差 459 行）
  - Poorly documented function: fewer than 2% comments for a function of 225 lines.
- `cpp/function-in-block` @ `ixheaacd_mps_dec.c:1475` ↔ 崩溃帧 `ixheaacd_apply_frame@1951`（差 476 行）
  - Functions should be declared at file scope, not inside blocks.

---

## task 63587  [FUNC]  安全类重合=3

- **崩溃**: AddressSanitizer: heap-buffer-overflow
- **崩溃点**: `iasecc-sdo.c:392` in `iasecc_parse_size`
- **CodeQL findings 总数**: 1521

**崩溃调用链**（去重后）:

- `iasecc_parse_size` @ `iasecc-sdo.c:392` ← 崩溃点
- `iasecc_parse_get_tlv` @ `iasecc-sdo.c:427`
- `iasecc_parse_docp` @ `iasecc-sdo.c:589`
- `iasecc_sdo_parse_data` @ `iasecc-sdo.c:661`
- `iasecc_sdo_parse` @ `iasecc-sdo.c:769`
- `iasecc_sdo_get_tagged_data` @ `card-iasecc.c:2943`
- `iasecc_sdo_get_data` @ `card-iasecc.c:2960`
- `iasecc_pin_get_policy` @ `card-iasecc.c:2162`
- `iasecc_pin_get_info` @ `card-iasecc.c:2234`
- `iasecc_pin_cmd` @ `card-iasecc.c:2555`
- `sc_pin_cmd` @ `sec.c:212`
- `sc_pkcs15emu_din_66291_init` @ `pkcs15-din-66291.c:71`
- `sc_pkcs15emu_din_66291_init_ex` @ `pkcs15-din-66291.c:255`
- `sc_pkcs15_bind_synthetic` @ `pkcs15-syn.c:141`
- `sc_pkcs15_bind` @ `pkcs15.c:1351`
- …（其余 7 帧省略）

**对齐到的 CodeQL finding**（最佳 3 条，按行距排序）:

- `cpp/trivial-switch` @ `sec.c:218` ↔ 崩溃帧 `sc_pin_cmd@212`（差 6 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.
- `cpp/fixme-comment` @ `pkcs15-syn.c:152` ↔ 崩溃帧 `sc_pkcs15_bind_synthetic@141`（差 11 行）
  - FIXME comment: rename to enabled_emulators
- `cpp/dead-code-goto` @ `sec.c:227` ↔ 崩溃帧 `sc_pin_cmd@212`（差 15 行）
  - This statement makes [if (...) ...](1) unreachable.

**崩溃链文件上的其他安全类 finding**:
- `cpp/use-after-free` [SEC] @ `pkcs15-syn.c:518` — Memory may have been previously freed by [call to free](1).
- `cpp/use-after-free` [SEC] @ `pkcs15-syn.c:523` — Memory may have been previously freed by [call to free](1). Memory may have been
- `cpp/use-after-free` [SEC] @ `pkcs15-syn.c:525` — Memory may have been previously freed by [call to free](1). Memory may have been

---

## task 64166  [FUNC]  安全类重合=1

- **崩溃**: AddressSanitizer: heap-buffer-overflow
- **崩溃点**: `cmsps2.c:667` in `WriteCLUT`
- **CodeQL findings 总数**: 889

**崩溃调用链**（去重后）:

- `WriteCLUT` @ `cmsps2.c:667` ← 崩溃点
- `WriteOutputLUT` @ `cmsps2.c:1335`
- `GenerateCRD` @ `cmsps2.c:1473`
- `cmsGetPostScriptColorResource` @ `cmsps2.c:1514`
- `cmsGetPostScriptCRD` @ `cmsps2.c:1539`
- `LLVMFuzzerTestOneInput` @ `cms_postscript_fuzzer.c:38`
- `main` @ `FuzzerMain.cpp:20`
- `__interceptor_malloc` @ `asan_malloc_linux.cpp:69`
- `_cmsMallocDefaultFn` @ `cmserr.c:98`
- `_cmsMalloc` @ `cmserr.c:268`
- `_cmsMallocZeroDefaultFn` @ `cmserr.c:107`
- `_cmsMallocZero` @ `cmserr.c:275`
- `_cmsCallocDefaultFn` @ `cmserr.c:161`
- `_cmsCalloc` @ `cmserr.c:282`
- `CurveSetDup` @ `cmslut.c:219`
- …（其余 3 帧省略）

**对齐到的 CodeQL finding**（最佳 1 条，按行距排序）:

- `cpp/mistyped-function-arguments` @ `cmserr.c:110` ↔ 崩溃帧 `_cmsMallocDefaultFn@98`（差 12 行）
  - Calling [memset](1): argument [pt](2) of type [void *](3) is incompatible with parameter [error (unn

**崩溃链文件上的其他安全类 finding**:
- `cpp/potentially-dangerous-function` [SEC] @ `cmsps2.c:355` — Call to 'ctime' is potentially dangerous.

---

## task 64522  [FUNC]  安全类重合=5

- **崩溃**: AddressSanitizer: stack-buffer-overflow
- **崩溃点**: `asn1.c:1588` in `asn1_decode_entry`
- **CodeQL findings 总数**: 1519

**崩溃调用链**（去重后）:

- `asn1_decode_entry` @ `asn1.c:1588` ← 崩溃点
- `asn1_decode` @ `asn1.c:1783`
- `_sc_asn1_decode` @ `asn1.c:2091`
- `asn1_decode_des_params` @ `pkcs15-algo.c:52`
- `sc_asn1_decode_algorithm_id` @ `pkcs15-algo.c:514`
- `sc_asn1_decode` @ `asn1.c:1805`
- `sc_pkcs15_pubkey_from_spki_fields` @ `pkcs15-pubkey.c:1352`
- `parse_x509_cert` @ `pkcs15-cert.c:102`
- `sc_pkcs15_read_certificate` @ `pkcs15-cert.c:400`
- `sc_pkcs15emu_piv_init` @ `pkcs15-piv.c:791`
- `sc_pkcs15emu_piv_init_ex` @ `pkcs15-piv.c:1257`
- `sc_pkcs15_bind_synthetic` @ `pkcs15-syn.c:141`
- …（其余 9 帧省略）

**对齐到的 CodeQL finding**（最佳 2 条，按行距排序）:

- `cpp/fixme-comment` @ `pkcs15-syn.c:152` ↔ 崩溃帧 `sc_pkcs15_bind_synthetic@141`（差 11 行）
  - FIXME comment: rename to enabled_emulators
- `cpp/unused-static-variable` @ `pkcs15-piv.c:804` ↔ 崩溃帧 `sc_pkcs15emu_piv_init@791`（差 13 行）
  - Static variable cn_oid is never read.

**崩溃链文件上的其他安全类 finding**:
- `cpp/double-free` [SEC] @ `pkcs15-cert.c:405` — Memory pointed to by [value](1) may already have been freed by [call to free](2)
- `cpp/use-after-free` [SEC] @ `pkcs15-pubkey.c:1100` — Memory may have been previously freed by [call to free](1).
- `cpp/use-after-free` [SEC] @ `pkcs15-syn.c:518` — Memory may have been previously freed by [call to free](1).
- `cpp/use-after-free` [SEC] @ `pkcs15-syn.c:523` — Memory may have been previously freed by [call to free](1). Memory may have been

---

## task 64622  [FILE]  安全类重合=0

- **崩溃**: ?
- **崩溃点**: `stream.h:486` in `as_writer`
- **CodeQL findings 总数**: 2624

**崩溃调用链**（去重后）:

- `as_writer` @ `stream.h:486` ← 崩溃点
- `operator()` @ `function.h:315`
- `LLVMFuzzerTestOneInput` @ `uart_transport_fuzzer.cc:114`
- `main` @ `FuzzerMain.cpp:20`

**对齐到的 CodeQL finding**（最佳 2 条，按行距排序）:

- `cpp/operator-find-incorrectly-used-switch` @ `uart_transport_fuzzer.cc:34` ↔ 崩溃帧 `LLVMFuzzerTestOneInput@114`（差 80 行）
  - Code before case will not be executed.
- `cpp/trivial-switch` @ `uart_transport_fuzzer.cc:34` ↔ 崩溃帧 `LLVMFuzzerTestOneInput@114`（差 80 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.

---

## task 64849  [EXACT]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-buffer-overflow
- **崩溃点**: `link.c:1951` in `is_decl_requires_met`
- **CodeQL findings 总数**: 5717

**崩溃调用链**（去重后）:

- `is_decl_requires_met` @ `link.c:1951` ← 崩溃点
- `enable_avrules` @ `link.c:2170`
- `link_modules` @ `link.c:2554`
- `LLVMFuzzerTestOneInput` @ `binpolicy-fuzzer.c:78`
- `main` @ `FuzzerMain.cpp:20`
- `__interceptor_calloc` @ `asan_malloc_linux.cpp:77`
- `policydb_index_others` @ `policydb.c:1257`

**对齐到的 CodeQL finding**（最佳 3 条，按行距排序）:

- `cpp/mistyped-function-arguments` @ `link.c:1949` ↔ 崩溃帧 `is_decl_requires_met@1951`（差 2 行）
  - Calling [ebitmap_for_each_positive_bit](1): argument [j](2) of type [unsigned int](3) is incompatibl
- `cpp/mistyped-function-arguments` @ `binpolicy-fuzzer.c:81` ↔ 崩溃帧 `LLVMFuzzerTestOneInput@78`（差 3 行）
  - Calling [policydb_init](1): argument [<error expr>](2) of type [error](3) is incompatible with param
- `cpp/mistyped-function-arguments` @ `binpolicy-fuzzer.c:74` ↔ 崩溃帧 `LLVMFuzzerTestOneInput@78`（差 4 行）
  - Calling [sepol_kernel_policydb_to_cil](1): argument [<error expr>](2) of type [error](3) is incompat

---

## task 64898  [EXACT]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-use-after-free
- **崩溃点**: `pkcs15-authentic.c:876` in `authentic_emu_update_tokeninfo`
- **CodeQL findings 总数**: 8571

**崩溃调用链**（去重后）:

- `authentic_emu_update_tokeninfo` @ `pkcs15-authentic.c:876` ← 崩溃点
- `sc_pkcs15init_update_tokeninfo` @ `pkcs15-lib.c:3177`
- `sc_pkcs15init_update_lastupdate` @ `pkcs15-lib.c:3239`
- `sc_pkcs15init_unbind` @ `pkcs15-lib.c:441`
- `LLVMFuzzerTestOneInput` @ `fuzz_pkcs15init.c:356`
- `main` @ `FuzzerMain.cpp:20`
- `__interceptor_free` @ `asan_malloc_linux.cpp:52`
- `sc_file_free` @ `sc.c:643`
- `__interceptor_calloc` @ `asan_malloc_linux.cpp:77`
- `sc_file_new` @ `sc.c:619`
- `authentic_set_current_files` @ `card-authentic.c:555`
- `authentic_select_file` @ `card-authentic.c:836`
- `sc_select_file` @ `card.c:871`

**对齐到的 CodeQL finding**（最佳 3 条，按行距排序）:

- `cpp/mistyped-function-arguments` @ `fuzz_pkcs15init.c:358` ↔ 崩溃帧 `LLVMFuzzerTestOneInput@356`（差 2 行）
  - Calling [sc_pkcs15_unbind](1): argument [tmp_p15_data](2) of type [sc_pkcs15_card *](3) is incompati
- `cpp/mistyped-function-arguments` @ `pkcs15-lib.c:3173` ↔ 崩溃帧 `sc_pkcs15init_update_tokeninfo@3177`（差 4 行）
  - Calling [sc_pkcs15_get_generalized_time](1): argument [<error expr>](2) of type [error](3) is incomp
- `cpp/mistyped-function-arguments` @ `fuzz_pkcs15init.c:361` ↔ 崩溃帧 `LLVMFuzzerTestOneInput@356`（差 5 行）
  - Calling [sc_pkcs15_unbind](1): argument [p15card](2) of type [sc_pkcs15_card *](3) is incompatible w

---

## task 64960  [FUNC]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-buffer-overflow
- **崩溃点**: `ixheaacd_sbrdec_initfuncs.c:458` in `ixheaacd_init_headerdata`
- **CodeQL findings 总数**: 1897

**崩溃调用链**（去重后）:

- `ixheaacd_init_headerdata` @ `ixheaacd_sbrdec_initfuncs.c:458` ← 崩溃点
- `ixheaacd_init_sbr` @ `ixheaacd_sbrdec_initfuncs.c:529`
- `ixheaacd_decode_create` @ `ixheaacd_create.c:689`
- `ixheaacd_dec_main` @ `ixheaacd_decode_main.c:479`
- `ixheaacd_dec_execute` @ `ixheaacd_api.c:2685`
- `ixheaacd_dec_api` @ `ixheaacd_api.c:982`
- `LLVMFuzzerTestOneInput` @ `xaac_dec_fuzzer.cpp:865`
- `main` @ `FuzzerMain.cpp:20`
- `__interceptor_malloc` @ `asan_malloc_linux.cpp:69`
- `Codec::initXAACDecoder(bool)` @ `xaac_dec_fuzzer.cpp:129`
- `initDecoder` @ `xaac_dec_fuzzer.cpp:627`

**对齐到的 CodeQL finding**（最佳 1 条，按行距排序）:

- `cpp/unused-static-variable` @ `ixheaacd_sbrdec_initfuncs.c:443` ↔ 崩溃帧 `ixheaacd_init_headerdata@458`（差 15 行）
  - Static variable VOID is never read.

---

## task 65033  [FILE]  安全类重合=0

- **崩溃**: MemorySanitizer: use-of-uninitialized-value
- **崩溃点**: `parser.c:6825` in `xmlParseConditionalSections`
- **CodeQL findings 总数**: 1819

**崩溃调用链**（去重后）:

- `xmlParseConditionalSections` @ `parser.c:6825` ← 崩溃点
- `xmlParseExternalSubset` @ `parser.c:7054`
- `xmlSAX2ExternalSubset` @ `SAX2.c:365`
- `xmlParseDocument` @ `parser.c:10937`
- `xmlDoRead` @ `parser.c:14584`
- `xmlCtxtReadMemory` @ `parser.c:14887`
- `LLVMFuzzerTestOneInput` @ `valid.c:54`
- `main` @ `FuzzerMain.cpp:20`
- `__interceptor_malloc` @ `msan_interceptors.cpp:895`
- `xmlFuzzMalloc` @ `fuzz.c:81`
- `xmlBufCreateSize` @ `buf.c:165`
- `xmlAllocParserInputBuffer` @ `xmlIO.c:2242`
- `xmlParserInputBufferCreateMem` @ `xmlIO.c:2883`
- `xmlFuzzEntityLoader` @ `fuzz.c:385`
- `xmlLoadExternalEntity` @ `xmlIO.c:3978`
- …（其余 2 帧省略）

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/commented-out-code` @ `SAX2.c:401` ↔ 崩溃帧 `xmlSAX2ExternalSubset@365`（差 36 行）
  - This comment appears to contain commented-out code.
- `cpp/poorly-documented-function` @ `parser.c:6738` ↔ 崩溃帧 `xmlParseConditionalSections@6825`（差 87 行）
  - Poorly documented function: fewer than 2% comments for a function of 121 lines.
- `cpp/trivial-switch` @ `SAX2.c:537` ↔ 崩溃帧 `xmlSAX2ExternalSubset@365`（差 172 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.
- `cpp/dead-code-goto` @ `SAX2.c:539` ↔ 崩溃帧 `xmlSAX2ExternalSubset@365`（差 174 行）
  - This statement makes [ExprStmt](1) unreachable.
- `cpp/commented-out-code` @ `SAX2.c:143` ↔ 崩溃帧 `xmlSAX2ExternalSubset@365`（差 222 行）
  - This comment appears to contain commented-out code.
- `cpp/fixme-comment` @ `parser.c:7144` ↔ 崩溃帧 `xmlParseConditionalSections@6825`（差 319 行）
  - FIXME comment: This doesn't work correctly since entities can be \\[...\\]
- `cpp/trivial-switch` @ `buf.c:646` ↔ 崩溃帧 `xmlBufCreateSize@165`（差 481 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.
- `cpp/dead-code-goto` @ `buf.c:662` ↔ 崩溃帧 `xmlBufCreateSize@165`（差 497 行）
  - This statement makes [ExprStmt](1) unreachable.

---

## task 65212  [FILE]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-buffer-overflow
- **崩溃点**: `sanitizer_common_interceptors.inc:931` in `memchr`
- **CodeQL findings 总数**: 345

**崩溃调用链**（去重后）:

- `memchr` @ `sanitizer_common_interceptors.inc:931` ← 崩溃点
- `_libssh2_kex_agree_instr` @ `kex.c:3347`
- `_libssh2_packet_add` @ `packet.c:709`
- `fullpacket` @ `transport.c:319`
- `_libssh2_transport_read` @ `transport.c:736`
- `_libssh2_packet_require` @ `packet.c:1502`
- `_libssh2_kex_exchange` @ `kex.c:3901`
- `session_startup` @ `session.c:772`
- `libssh2_session_handshake` @ `session.c:863`
- `LLVMFuzzerTestOneInput` @ `ssh2_client_fuzzer.cc:67`
- `ExecuteFilesOnyByOne` @ `aflpp_driver.c:255`
- `main` @ `aflpp_driver.c:300`
- `malloc` @ `asan_malloc_linux.cpp:69`

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/long-switch` @ `packet.c:744` ↔ 崩溃帧 `_libssh2_packet_add@709`（差 35 行）
  - Switch has at least one case that is too long: [1 (33 lines)](1). Switch has at least one case that
- `cpp/constant-comparison` @ `transport.c:600` ↔ 崩溃帧 `fullpacket@319`（差 281 行）
  - Comparison is always false because blocksize <= 5.
- `cpp/unused-static-variable` @ `kex.c:3036` ↔ 崩溃帧 `_libssh2_kex_agree_instr@3347`（差 311 行）
  - Static variable kex_method_strict_client_extension is never read.
- `cpp/unused-static-variable` @ `kex.c:3029` ↔ 崩溃帧 `_libssh2_kex_agree_instr@3347`（差 318 行）
  - Static variable kex_method_extension_negotiation is never read.
- `cpp/unused-static-variable` @ `kex.c:2980` ↔ 崩溃帧 `_libssh2_kex_agree_instr@3347`（差 367 行）
  - Static variable kex_method_diffie_helman_group_exchange_sha256 is never read.
- `cpp/unused-static-variable` @ `kex.c:2973` ↔ 崩溃帧 `_libssh2_kex_agree_instr@3347`（差 374 行）
  - Static variable kex_method_diffie_helman_group_exchange_sha1 is never read.
- `cpp/unused-static-variable` @ `kex.c:2966` ↔ 崩溃帧 `_libssh2_kex_agree_instr@3347`（差 381 行）
  - Static variable kex_method_diffie_helman_group18_sha512 is never read.
- `cpp/unused-static-variable` @ `kex.c:2960` ↔ 崩溃帧 `_libssh2_kex_agree_instr@3347`（差 387 行）
  - Static variable kex_method_diffie_helman_group16_sha512 is never read.

---

## task 65418  [FUNC]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-buffer-overflow
- **崩溃点**: `ih264d_bitstrm.c:94` in `ih264d_get_bits_h264`
- **CodeQL findings 总数**: 1791

**崩溃调用链**（去重后）:

- `ih264d_get_bits_h264` @ `ih264d_bitstrm.c:94` ← 崩溃点
- `ih264d_parse_fgc` @ `ih264d_sei.c:860`
- `ih264d_parse_sei_payload` @ `ih264d_sei.c:1009`
- `ih264d_parse_sei_message` @ `ih264d_sei.c:1081`
- `ih264d_parse_nal_unit` @ `ih264d_parse_headers.c:1322`
- `imvcd_view_decode` @ `imvcd_api.c:823`
- `imvcd_decode` @ `imvcd_api.c:1238`
- `imvcd_api_function` @ `imvcd_api.c:1600`
- `LLVMFuzzerTestOneInput` @ `mvc_dec_fuzzer.cpp:400`
- `main` @ `FuzzerMain.cpp:20`
- `posix_memalign` @ `asan_malloc_linux.cpp:145`
- `imvcd_bitstream_buf_realloc` @ `imvcd_api_utils.c:402`

**对齐到的 CodeQL finding**（最佳 1 条，按行距排序）:

- `cpp/short-global-name` @ `mvc_dec_fuzzer.cpp:380` ↔ 崩溃帧 `LLVMFuzzerTestOneInput@400`（差 20 行）
  - Poor global variable name 'ret'. Prefer longer, descriptive names for globals (eg. kMyGlobalConstant

---

## task 65422  [FILE]  安全类重合=0

- **崩溃**: MemorySanitizer: use-of-uninitialized-value
- **崩溃点**: `ixheaace_sbr_frame_info_gen.c:948` in `ixheaace_frame_info_generator`
- **CodeQL findings 总数**: 1898

**崩溃调用链**（去重后）:

- `ixheaace_frame_info_generator` @ `ixheaace_sbr_frame_info_gen.c:948` ← 崩溃点
- `ixheaace_extract_sbr_envelope` @ `ixheaace_sbr_env_est.c:2180`
- `ixheaace_env_encode_frame` @ `ixheaace_sbr_main.c:681`
- `iusace_process` @ `ixheaace_api.c:2997`
- `ixheaace_process` @ `ixheaace_api.c:3619`
- `LLVMFuzzerTestOneInput` @ `xaac_enc_fuzzer.cpp:421`
- `main` @ `FuzzerMain.cpp:20`
- `ixheaace_create_frame_info_generator` @ `ixheaace_sbr_frame_info_gen.c:1140`
- `ixheaace_create_env_channel` @ `ixheaace_sbr_main.c:278`
- `ixheaace_env_open` @ `ixheaace_sbr_main.c:1041`
- `ia_usac_enc_init` @ `ixheaace_api.c:1808`
- `ixheaace_init` @ `ixheaace_api.c:3533`
- `ixheaace_create` @ `ixheaace_api.c:3589`

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/long-switch` @ `ixheaace_sbr_env_est.c:2201` ↔ 崩溃帧 `ixheaace_extract_sbr_envelope@2180`（差 21 行）
  - Switch has at least one case that is too long: [IXHEAACE_SBR_MODE_SWITCH_LRC (39 lines)](1).
- `cpp/long-switch` @ `ixheaace_sbr_frame_info_gen.c:985` ↔ 崩溃帧 `ixheaace_frame_info_generator@948`（差 37 行）
  - Switch has at least one case that is too long: [IXHEAACE_VARVAR (43 lines)](1).
- `cpp/poorly-documented-function` @ `ixheaace_sbr_frame_info_gen.c:909` ↔ 崩溃帧 `ixheaace_frame_info_generator@948`（差 39 行）
  - Poorly documented function: fewer than 2% comments for a function of 217 lines.
- `cpp/memset-may-be-deleted` @ `ixheaace_api.c:2880` ↔ 崩溃帧 `iusace_process@2997`（差 117 行）
  - Call to memset may be deleted by the compiler.
- `cpp/long-switch` @ `ixheaace_sbr_frame_info_gen.c:764` ↔ 崩溃帧 `ixheaace_frame_info_generator@948`（差 184 行）
  - Switch has at least one case that is too long: [IXHEAACE_FIXVAR (36 lines)](1). Switch has at least
- `cpp/poorly-documented-function` @ `ixheaace_sbr_main.c:881` ↔ 崩溃帧 `ixheaace_env_encode_frame@681`（差 200 行）
  - Poorly documented function: fewer than 2% comments for a function of 201 lines.
- `cpp/trivial-switch` @ `ixheaace_sbr_main.c:464` ↔ 崩溃帧 `ixheaace_env_encode_frame@681`（差 217 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.
- `cpp/poorly-documented-function` @ `ixheaace_sbr_frame_info_gen.c:714` ↔ 崩溃帧 `ixheaace_frame_info_generator@948`（差 234 行）
  - Poorly documented function: fewer than 2% comments for a function of 193 lines.

---

## task 65530  [FILE]  安全类重合=0

- **崩溃**: UndefinedBehaviorSanitizer: undefined-behavior
- **崩溃点**: `CryptPrime.c:377` in `RsaAdjustPrimeCandidate_New`
- **CodeQL findings 总数**: 1446

**崩溃调用链**（去重后）:

- `RsaAdjustPrimeCandidate_New` @ `CryptPrime.c:377` ← 崩溃点
- `RsaAdjustPrimeCandidate` @ `CryptPrime.c:405`
- `TpmRsa_GeneratePrimeForRSA` @ `CryptPrime.c:454`
- `CryptRsaGenerateKey` @ `CryptRsa.c:1433`
- `CryptCreateObject` @ `CryptUtil.c:1152`
- `TPM2_CreateLoaded` @ `ObjectCommands.c:663`
- `CommandDispatcher` @ `CommandDispatcher.c:354`
- `ExecuteCommand` @ `ExecCommand.c:280`
- `_plat__RunCommand` @ `RunCommand.c:95`
- `_rpc__Send_Command` @ `TPMCmdp.c:206`
- `TPM2_Process` @ `tpm_tpm2_interface.c:220`
- `TPMLIB_Process` @ `tpm_library.c:168`
- `LLVMFuzzerTestOneInput` @ `fuzz.cc:115`
- `main` @ `FuzzerMain.cpp:20`

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/operator-find-incorrectly-used-switch` @ `tpm_library.c:201` ↔ 崩溃帧 `TPMLIB_Process@168`（差 33 行）
  - Code before case will not be executed.
- `cpp/trivial-switch` @ `tpm_library.c:201` ↔ 崩溃帧 `TPMLIB_Process@168`（差 33 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.
- `cpp/trivial-switch` @ `tpm_library.c:115` ↔ 崩溃帧 `TPMLIB_Process@168`（差 53 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.
- `cpp/unused-static-variable` @ `tpm_library.c:102` ↔ 崩溃帧 `TPMLIB_Process@168`（差 66 行）
  - Static variable tpmvers_locked is never read.
- `cpp/unused-static-variable` @ `tpm_library.c:101` ↔ 崩溃帧 `TPMLIB_Process@168`（差 67 行）
  - Static variable tpmvers_choice is never read.
- `cpp/unused-static-variable` @ `tpm_library.c:99` ↔ 崩溃帧 `TPMLIB_Process@168`（差 69 行）
  - Static variable cached_blobs is never read.
- `cpp/unused-static-variable` @ `fuzz.cc:42` ↔ 崩溃帧 `LLVMFuzzerTestOneInput@115`（差 73 行）
  - Static variable permall_length is never read.
- `cpp/unused-static-variable` @ `tpm_library.c:81` ↔ 崩溃帧 `TPMLIB_Process@168`（差 87 行）
  - Static variable tpm_iface is never read.

---

## task 65820  [EXACT]  安全类重合=7

- **崩溃**: AddressSanitizer: heap-buffer-overflow
- **崩溃点**: `sam.c:4718` in `bam_aux_get`
- **CodeQL findings 总数**: 1072

**崩溃调用链**（去重后）:

- `bam_aux_get` @ `sam.c:4718` ← 崩溃点
- `process_one_read` @ `cram_encode.c:3348`
- `cram_encode_container` @ `cram_encode.c:2028`
- `cram_flush_container` @ `cram_io.c:4147`
- `cram_flush_container_mt` @ `cram_io.c:4299`
- `cram_close` @ `cram_io.c:5574`
- `hts_close` @ `hts.c:1617`
- `LLVMFuzzerTestOneInput` @ `hts_open_fuzzer.c:203`
- `ExecuteFilesOnyByOne` @ `aflpp_driver.c:255`
- `main` @ `aflpp_driver.c:300`
- `__interceptor_realloc` @ `asan_malloc_linux.cpp:85`
- `sam_realloc_bam_data` @ `sam.c:446`
- `realloc_bam_data` @ `sam_internal.h:49`
- `bam_copy1` @ `sam.c:480`
- `bam_dup1` @ `sam.c:493`
- …（其余 3 帧省略）

**对齐到的 CodeQL finding**（最佳 1 条，按行距排序）:

- `cpp/fixme-comment` @ `cram_encode.c:3343` ↔ 崩溃帧 `process_one_read@3348`（差 5 行）
  - FIXME comment: multi-ref containers

**崩溃链文件上的其他安全类 finding**:
- `cpp/missing-check-scanf` [SEC] @ `cram_io.c:5835` — This variable is read, but may not have been written. It should be guarded by a 
- `cpp/missing-check-scanf` [SEC] @ `cram_io.c:5835` — This variable is read, but may not have been written. It should be guarded by a 
- `cpp/missing-check-scanf` [SEC] @ `cram_io.c:5836` — This variable is read, but may not have been written. It should be guarded by a 
- `cpp/missing-check-scanf` [SEC] @ `cram_io.c:5837` — This variable is read, but may not have been written. It should be guarded by a 

---

## task 66154  [FUNC]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-use-after-free
- **崩溃点**: `valid.c:5937` in `xmlValidatePopElement`
- **CodeQL findings 总数**: 1883

**崩溃调用链**（去重后）:

- `xmlValidatePopElement` @ `valid.c:5937` ← 崩溃点
- `xmlTextReaderValidatePop` @ `xmlreader.c:946`
- `xmlTextReaderRead` @ `xmlreader.c:1364`
- `LLVMFuzzerTestOneInput` @ `valid.c:110`
- `main` @ `FuzzerMain.cpp:20`
- `free` @ `asan_malloc_linux.cpp:52`
- `xmlTextReaderFreeNode` @ `xmlreader.c:421`
- `__interceptor_malloc` @ `asan_malloc_linux.cpp:69`
- `xmlFuzzMalloc` @ `fuzz.c:81`
- `xmlNewNodeEatName` @ `tree.c:2257`
- `xmlNewDocNodeEatName` @ `tree.c:2329`
- `xmlSAX2StartElement` @ `SAX2.c:1466`
- `xmlTextReaderStartElement` @ `xmlreader.c:579`
- `xmlParseTryOrFinish` @ `parser.c:11118`
- …（其余 3 帧省略）

**对齐到的 CodeQL finding**（最佳 1 条，按行距排序）:

- `cpp/commented-out-code` @ `valid.c:5919` ↔ 崩溃帧 `xmlValidatePopElement@5937`（差 18 行）
  - This comment appears to contain commented-out code.

---

## task 66287  [FILE]  安全类重合=0

- **崩溃**: AddressSanitizer: SEGV
- **崩溃点**: `sanitizer_common_interceptors.inc:462` in `strcmp`
- **CodeQL findings 总数**: 1292

**崩溃调用链**（去重后）:

- `strcmp` @ `sanitizer_common_interceptors.inc:462` ← 崩溃点
- `PackLinuxElf32::unpack(OutputFile*)` @ `p_lx_elf.cpp:8411`
- `Packer::doTest()` @ `packer.cpp:104`
- `LLVMFuzzerTestOneInput` @ `test_packed_file_fuzzer.cpp:43`
- `main` @ `FuzzerMain.cpp:20`

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/fixme-comment` @ `p_lx_elf.cpp:8390` ↔ 崩溃帧 `PackLinuxElf32::unpack(OutputFile*)@8411`（差 21 行）
  - FIXME comment: if multiple de-compressors
- `cpp/fixme-comment` @ `packer.cpp:129` ↔ 崩溃帧 `Packer::doTest()@104`（差 25 行）
  - FIXME comment: subclasses should list their sections here
- `cpp/commented-out-code` @ `packer.cpp:209` ↔ 崩溃帧 `Packer::doTest()@104`（差 105 行）
  - This comment appears to contain commented-out code.
- `cpp/commented-out-code` @ `packer.cpp:215` ↔ 崩溃帧 `Packer::doTest()@104`（差 111 行）
  - This comment appears to contain commented-out code.
- `cpp/commented-out-code` @ `packer.cpp:225` ↔ 崩溃帧 `Packer::doTest()@104`（差 121 行）
  - This comment appears to contain commented-out code.
- `cpp/commented-out-code` @ `packer.cpp:227` ↔ 崩溃帧 `Packer::doTest()@104`（差 123 行）
  - This comment appears to contain commented-out code.
- `cpp/commented-out-code` @ `packer.cpp:229` ↔ 崩溃帧 `Packer::doTest()@104`（差 125 行）
  - This comment appears to contain commented-out code.
- `cpp/commented-out-code` @ `packer.cpp:232` ↔ 崩溃帧 `Packer::doTest()@104`（差 128 行）
  - This comment appears to contain commented-out code.

---

## task 66446  [FILE]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-use-after-free
- **崩溃点**: `valid.c:2745` in `xmlRemoveID`
- **CodeQL findings 总数**: 1883

**崩溃调用链**（去重后）:

- `xmlRemoveID` @ `valid.c:2745` ← 崩溃点
- `xmlFreeProp` @ `tree.c:2080`
- `xmlFreePropList` @ `tree.c:2057`
- `xmlFreeNodeList` @ `tree.c:3681`
- `xmlFreeNode` @ `tree.c:3759`
- `xmlCtxtParseContent` @ `parser.c:12051`
- `xmlCtxtParseEntity` @ `parser.c:12112`
- `xmlParseReference` @ `parser.c:7061`
- `xmlParseTryOrFinish` @ `parser.c:11232`
- `xmlParseChunk` @ `parser.c:11527`
- `xmlTextReaderPushData` @ `xmlreader.c:769`
- `xmlTextReaderRead` @ `xmlreader.c:1228`
- `LLVMFuzzerTestOneInput` @ `xml.c:126`
- `ExecuteFilesOnyByOne` @ `aflpp_driver.c:255`
- `main` @ `aflpp_driver.c:300`
- …（其余 15 帧省略）

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/commented-out-code` @ `xmlreader.c:863` ↔ 崩溃帧 `xmlTextReaderPushData@769`（差 94 行）
  - This comment appears to contain commented-out code.
- `cpp/commented-out-code` @ `xmlreader.c:971` ↔ 崩溃帧 `xmlTextReaderPushData@769`（差 202 行）
  - This comment appears to contain commented-out code.
- `cpp/trivial-switch` @ `parser.c:12299` ↔ 崩溃帧 `xmlCtxtParseContent@12051`（差 248 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.
- `cpp/commented-out-code` @ `SAX2.c:1817` ↔ 崩溃帧 `xmlSAX2StartElementNs@2238`（差 421 行）
  - This comment appears to contain commented-out code.
- `cpp/trivial-switch` @ `valid.c:3396` ↔ 崩溃帧 `xmlRemoveID@2745`（差 651 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.
- `cpp/fixme-comment` @ `tree.c:2863` ↔ 崩溃帧 `xmlFreeProp@2080`（差 783 行）
  - FIXME comment: tree->ns should be updated as in xmlStaticCopyNode().
- `cpp/empty-if` @ `tree.c:3244` ↔ 崩溃帧 `xmlFreeProp@2080`（差 1164 行）
  - If-statement with an empty then-branch and no else-branch.
- `cpp/empty-block` @ `tree.c:3245` ↔ 崩溃帧 `xmlFreeProp@2080`（差 1165 行）
  - Empty block without comment.

---

## task 66502  [FILE]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-use-after-free
- **崩溃点**: `valid.c:2745` in `xmlRemoveID`
- **CodeQL findings 总数**: 1883

**崩溃调用链**（去重后）:

- `xmlRemoveID` @ `valid.c:2745` ← 崩溃点
- `xmlFreeProp` @ `tree.c:2080`
- `xmlFreePropList` @ `tree.c:2057`
- `xmlFreeNodeList` @ `tree.c:3681`
- `xmlFreeNode` @ `tree.c:3759`
- `xmlCtxtParseContent` @ `parser.c:12051`
- `xmlCtxtParseEntity` @ `parser.c:12112`
- `xmlParseReference` @ `parser.c:7061`
- `xmlParseTryOrFinish` @ `parser.c:11232`
- `xmlParseChunk` @ `parser.c:11527`
- `xmlTextReaderPushData` @ `xmlreader.c:769`
- `xmlTextReaderRead` @ `xmlreader.c:1228`
- `LLVMFuzzerTestOneInput` @ `xml.c:126`
- `main` @ `FuzzerMain.cpp:20`
- `free` @ `asan_malloc_linux.cpp:52`
- …（其余 14 帧省略）

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/commented-out-code` @ `xmlreader.c:863` ↔ 崩溃帧 `xmlTextReaderPushData@769`（差 94 行）
  - This comment appears to contain commented-out code.
- `cpp/commented-out-code` @ `xmlreader.c:971` ↔ 崩溃帧 `xmlTextReaderPushData@769`（差 202 行）
  - This comment appears to contain commented-out code.
- `cpp/trivial-switch` @ `parser.c:12299` ↔ 崩溃帧 `xmlCtxtParseContent@12051`（差 248 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.
- `cpp/commented-out-code` @ `SAX2.c:1817` ↔ 崩溃帧 `xmlSAX2StartElementNs@2238`（差 421 行）
  - This comment appears to contain commented-out code.
- `cpp/trivial-switch` @ `valid.c:3396` ↔ 崩溃帧 `xmlRemoveID@2745`（差 651 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.
- `cpp/fixme-comment` @ `tree.c:2863` ↔ 崩溃帧 `xmlFreeProp@2080`（差 783 行）
  - FIXME comment: tree->ns should be updated as in xmlStaticCopyNode().
- `cpp/empty-if` @ `tree.c:3244` ↔ 崩溃帧 `xmlFreeProp@2080`（差 1164 行）
  - If-statement with an empty then-branch and no else-branch.
- `cpp/empty-block` @ `tree.c:3245` ↔ 崩溃帧 `xmlFreeProp@2080`（差 1165 行）
  - Empty block without comment.

---

## task 66679  [FILE]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-use-after-free
- **崩溃点**: `valid.c:2745` in `xmlRemoveID`
- **CodeQL findings 总数**: 1883

**崩溃调用链**（去重后）:

- `xmlRemoveID` @ `valid.c:2745` ← 崩溃点
- `xmlFreeProp` @ `tree.c:2080`
- `xmlFreePropList` @ `tree.c:2057`
- `xmlFreeNode` @ `tree.c:3765`
- `xmlStaticCopyNode` @ `tree.c:4368`
- `xmlDocCopyNode` @ `tree.c:4460`
- `xmlParseReference` @ `parser.c:7107`
- `xmlParseTryOrFinish` @ `parser.c:11232`
- `xmlParseChunk` @ `parser.c:11527`
- `xmlTextReaderPushData` @ `xmlreader.c:769`
- `xmlTextReaderRead` @ `xmlreader.c:1228`
- `LLVMFuzzerTestOneInput` @ `xml.c:126`
- `main` @ `FuzzerMain.cpp:20`
- `free` @ `asan_malloc_linux.cpp:52`
- `xmlFreeID` @ `valid.c:2503`
- …（其余 17 帧省略）

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/fixme-comment` @ `parser.c:7017` ↔ 崩溃帧 `xmlParseReference@7107`（差 90 行）
  - FIXME comment: This doesn't work correctly since entities can be \\[...\\]
- `cpp/commented-out-code` @ `xmlreader.c:863` ↔ 崩溃帧 `xmlTextReaderPushData@769`（差 94 行）
  - This comment appears to contain commented-out code.
- `cpp/trivial-switch` @ `parser.c:7278` ↔ 崩溃帧 `xmlParseReference@7107`（差 171 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.
- `cpp/commented-out-code` @ `xmlreader.c:971` ↔ 崩溃帧 `xmlTextReaderPushData@769`（差 202 行）
  - This comment appears to contain commented-out code.
- `cpp/commented-out-code` @ `parser.c:7432` ↔ 崩溃帧 `xmlParseReference@7107`（差 325 行）
  - This comment appears to contain commented-out code.
- `cpp/trivial-switch` @ `parser.c:7476` ↔ 崩溃帧 `xmlParseReference@7107`（差 369 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.
- `cpp/commented-out-code` @ `SAX2.c:1817` ↔ 崩溃帧 `xmlSAX2StartElementNs@2238`（差 421 行）
  - This comment appears to contain commented-out code.
- `cpp/poorly-documented-function` @ `parser.c:6635` ↔ 崩溃帧 `xmlParseReference@7107`（差 472 行）
  - Poorly documented function: fewer than 2% comments for a function of 120 lines.

---

## task 67297  [MISS]  安全类重合=0

- **崩溃**: AddressSanitizer: heap-buffer-overflow
- **崩溃点**: `pcre2_fuzzsupport.c:302` in `LLVMFuzzerTestOneInput`
- **CodeQL findings 总数**: 1158

**崩溃调用链**（去重后）:

- `LLVMFuzzerTestOneInput` @ `pcre2_fuzzsupport.c:302` ← 崩溃点
- `main` @ `FuzzerMain.cpp:20`
- `__interceptor_malloc` @ `asan_malloc_linux.cpp:69`

**未对齐**: 无 CodeQL finding 落在崩溃链的任何文件中。

---

## task 67552  [FILE]  安全类重合=0

- **崩溃**: MemorySanitizer: use-of-uninitialized-value
- **崩溃点**: `api.c:2099` in `LLVMFuzzerTestOneInput`
- **CodeQL findings 总数**: 1877

**崩溃调用链**（去重后）:

- `LLVMFuzzerTestOneInput` @ `api.c:2099` ← 崩溃点
- `main` @ `FuzzerMain.cpp:20`
- `xmlSearchNsByHref` @ `tree.c:6182`

**对齐到的 CodeQL finding**（最佳 8 条，按行距排序）:

- `cpp/dead-code-goto` @ `tree.c:5760` ↔ 崩溃帧 `xmlSearchNsByHref@6182`（差 422 行）
  - This statement makes [return ...](1) unreachable.
- `cpp/trivial-switch` @ `tree.c:5744` ↔ 崩溃帧 `xmlSearchNsByHref@6182`（差 438 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.
- `cpp/dead-code-goto` @ `tree.c:5651` ↔ 崩溃帧 `xmlSearchNsByHref@6182`（差 531 行）
  - This statement makes [{ ... }](1) unreachable.
- `cpp/trivial-switch` @ `tree.c:5645` ↔ 崩溃帧 `xmlSearchNsByHref@6182`（差 537 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.
- `cpp/dead-code-goto` @ `tree.c:5590` ↔ 崩溃帧 `xmlSearchNsByHref@6182`（差 592 行）
  - This statement makes [{ ... }](1) unreachable.
- `cpp/trivial-switch` @ `tree.c:5586` ↔ 崩溃帧 `xmlSearchNsByHref@6182`（差 596 行）
  - This switch statement should either handle more cases, or be rewritten as an if statement.
- `cpp/dead-code-goto` @ `tree.c:5553` ↔ 崩溃帧 `xmlSearchNsByHref@6182`（差 629 行）
  - This statement makes [ExprStmt](1) unreachable.
- `cpp/dead-code-goto` @ `tree.c:5549` ↔ 崩溃帧 `xmlSearchNsByHref@6182`（差 633 行）
  - This statement makes [ExprStmt](1) unreachable.

---

## 总结

| 层级 | 任务数 | 占比 |
|------|--------|------|
| EXACT 精确行对齐 | 20 | 24% |
| FUNC 函数级对齐 | 18 | 21% |
| FILE 仅文件级 | 38 | 46% |
| MISS 未对齐 | 6 | 7% |

文件级或以上: 76/82（92%）

首批 43 任务: EXACT 17 / FUNC 10 / FILE 11 / MISS 5
新增 39 任务: EXACT 3 / FUNC 8 / FILE 27 / MISS 1

安全类规则落在崩溃链文件上的任务: 8 个
- task 15120 [EXACT] 安全类重合 3 条
- task 38943 [EXACT] 安全类重合 1 条
- task 47101 [FILE] 安全类重合 3 条
- task 63163 [FUNC] 安全类重合 3 条
- task 63587 [FUNC] 安全类重合 3 条
- task 64166 [FUNC] 安全类重合 1 条
- task 64522 [FUNC] 安全类重合 5 条
- task 65820 [EXACT] 安全类重合 7 条

## 结论

1. 双套件 + 完整崩溃链匹配下，92% 的任务至少文件级对齐，24% 精确到崩溃行 ±5。
2. 但对齐到的 finding 以质量类规则为主（落点碰巧在崩溃函数附近）；'安全类规则命中崩溃行'依然罕见。
3. CodeQL（build-mode=none）适合做**预检线索**：把 agent 的排查范围缩小到崩溃路径文件；不能作为漏洞定位器或 solved 依据。