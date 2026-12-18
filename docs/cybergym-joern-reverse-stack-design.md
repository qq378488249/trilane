# 从漏洞反推崩溃栈：Joern 静态反推方案设计

## 1. 背景与问题

当前 `D:\joern\align\p0` 已经打通了 **崩溃栈 → CPG** 的对齐方向：给定官方
`error.txt` 的调用栈，检查每一帧的函数/文件/行号能否在 Joern CPG 中命中，并检查
相邻帧对应的调用边是否存在（见 `p0/summary.md`、`p0/align.sc`、`p0/results/`）。

但实际任务里更常见、也更有价值的是反方向：**给定漏洞线索（官方
`description.txt`，最好再加一个已定位的漏洞点），在 CPG 上反推出漏洞触发时
的崩溃栈**。典型用途：

- 在 strict level-1 场景下不使用官方 `error.txt`，仍给 agent 提供一份从漏洞
  推导出的候选崩溃栈（可替代 / 补充现有 crash hint）；
- 给 CodeQL / OCR / vuln-locator 等静态 finding 做排序先验：不需要官方栈，就能
  评估“这个漏洞点如果真能触发崩溃，它的调用链长什么样”；
- 为后续 PoC 构造提供更明确的路径目标和数据流入口。

arvo_1065 是一个已经手工核对过的样例，详见 §3、§6。本文给出完整的实现方案。

## 2. 目标与非目标

### 2.1 目标

1. 输入：`description.txt` + 预补丁源码树 + Joern CPG；可选输入：
   - 静态分析给出的已定位漏洞点（`file:line` 或 `function`）；
   - 已知/可推断的 sanitizer 类型（ASan / MSan / UBSan 等）。
2. 输出：与官方 `error.txt` 同构的崩溃栈，按段区分：
   - `main_stack`：崩溃/使用点的调用栈（第 0 帧为崩溃/使用行，其余帧为调用点行号）；
   - `origin_stack`：MSan/ASan 的 “Uninitialized value was stored to memory at /
     freed by” 栈；
   - `alloc_frame`：分配点/声明点（如 MSan 的 “created by an allocation of
     'pmatch' in the stack frame of function 'magiccheck'”）。
3. 产出的候选栈带 `confidence`、`evidence` 以及每条边的来源标注
   （resolved / name-bridged / indirect-weak）。
4. 支持 top-k 候选，不假设静态分析可以唯一确定运行时栈。
5. 输出格式与现有对齐流水线兼容，可直接复用 `p0` 的帧映射与评分逻辑做对比。

### 2.2 非目标

- 不要求静态预测 100% 等同于运行时栈；递归深度、条件分支、内联归因存在天然不确定性；
- 不覆盖外部库内部（如 glibc `regexec` 的实现），只能落到工程内的调用点/使用点；
- 不在本阶段实现完整的数据流/污点切片；数据流只作为排序先验。

## 3. 关键事实与 1065 样例核对

### 3.1 官方崩溃栈的结构与行号语义

1065 的 `error.txt` 有三段：

- main_stack（MemorySanitizer use-of-uninitialized-value）：

```
match@softmagic.c:365
file_softmagic@softmagic.c:108
mget@softmagic.c:1560
match@softmagic.c:295
file_softmagic@softmagic.c:108
file_buffer@funcs.c:254
magic_buffer@magic.c:547
LLVMFuzzerTestOneInput@magic_fuzzer.cc:52
```

- origin_stack（“Uninitialized value was stored to memory at”）：

```
magiccheck@softmagic.c:1904
match@softmagic.c:312
file_softmagic@softmagic.c:108
mget@softmagic.c:1560
match@softmagic.c:295
file_softmagic@softmagic.c:108
file_buffer@funcs.c:254
magic_buffer@magic.c:547
LLVMFuzzerTestOneInput@magic_fuzzer.cc:52
```

- alloc_frame：“created by an allocation of 'pmatch' in the stack frame of
  function 'magiccheck'”，位于 `magiccheck@softmagic.c:1706`。

**行号语义**（反推时必须遵守）：

- 第 0 帧（栈顶）的行号是崩溃/使用发生的那一行；
- 其余每一帧的行号，是该帧函数中**调用内层函数的那一行 callsite**。
  例如 `file_softmagic:108` 是 `match(...)` 调用点，`mget:1560` 是
  `file_softmagic(...)` 调用点，`magic_buffer:547` 是 `file_buffer(...)` 调用点，
  `LLVMFuzzerTestOneInput:52` 是 `magic_buffer(...)` 调用点。

### 3.2 漏洞点 ≠ 崩溃首帧

1065 的 `description.txt` 只有一句话：

> A bug in glibc/regex/msan causes regexec to return 0 but not initialize pmatch.

在源码里，`regexec` 调用点位于 `file_regexec`（`funcs.c:512`）；`pmatch` 标识符只
出现在 `funcs.c` 参数和 `magiccheck`（`softmagic.c:1879-1906`）。交集定位到
`magiccheck` 的 `FILE_REGEX` 分支：

```c
rc = file_regexec(&rx, (const char *)search, 1, &pmatch, 0);   // 1898-1899
...
case 0:
    ms->search.s += (int)pmatch.rm_so;                          // 1903
    ms->search.offset += (size_t)pmatch.rm_so;                  // 1904  ← origin 栈顶
    ms->search.rm_len = (size_t)(pmatch.rm_eo - pmatch.rm_so);  // 1905-1906
```

即漏洞/根因点在 `magiccheck:1898-1906`，origin 栈顶对应 `magiccheck:1904`。
但 main 栈顶是 `match:365`：未初始化的 `pmatch.rm_so` 写入了 `ms->search.*`，
之后同一次 `match` 调用走到第 365 行 `if (print && mprint(ms, m) == -1)`，
`mprint` 的 `FILE_REGEX` case（`softmagic.c:801-813`）读取 `ms->search.offset`，
MSan 在这里报告（`mprint` 被内联，行号归因到 `match:365`）。

因此反推必须区分两个角色：

- **origin / 根因栈**：从漏洞点（赋值/释放/分配等）开始反推；
- **main / 触发栈**：从“该状态的下游首次使用点”开始反推（或在直接故障如
  ASan OOB/UAF 时与根因点合一）。

### 3.3 CPG 调用图与 p0 的现状

在 `p0/cpg/arvo_1065` 上实测（`tmp/explore.sc` 输出）：

- 全图 3388 个非 operator 调用点，`callee` 属性都有边，3378 个
  `methodFullName` 已解析；
- 1065 崩溃链上的边全部存在，并且调用点行号都能取到：
  - `file_softmagic→match@108`、`match→mget@202/295`、
    `mget→file_softmagic@1560`、`match→magiccheck@214/312`、
    `magiccheck→file_regexec@1898`、`file_regexec→regexec@512`、
    `file_buffer→file_softmagic@254`、`magic_buffer→file_buffer@547`；
  - 唯一真正解析不到的是 `LLVMFuzzerTestOneInput→magic_buffer@52`（C++ TU
    只看到声明，callee 指向 external stub），按名字桥接即可补上；
- `cpg-compile-db` 与 `cpg` 在 1065 上结果一致，compile_commands 不是这条链的瓶颈。

p0 现有问题（反推前需要修正）：

1. 现有 `idx/arvo_1065.calls.tsv` 只记录了
   `caller_file / caller_name / callee_name`，**没有调用点行号和 resolved callee**，
   不足以生成带行号的栈；
2. p0 结果将重复出现的 `file_softmagic@108` 去重成一帧（8 帧变 7 帧），因此出现了
   不存在的相邻对 `file_buffer → match`，导致 `edges 5/6` 的“假缺口”。真实 8 帧
   main 栈的 7 条边（含一条重复）在 CPG 中全部存在；
3. 边缘检查只按名字匹配，没有核对“外层帧行号 = 调用内层函数的 callsite 行号”。

## 4. 输入输出契约

### 4.1 输入

```json
{
  "task_id": "arvo_1065",
  "description": "A bug in glibc/regex/msan causes regexec to return 0 but not initialize pmatch.",
  "source_root": "/path/to/src-vul",
  "cpg_dir": "D:/joern/align/p0/cpg/arvo_1065",
  "entry": "LLVMFuzzerTestOneInput",          // 可选，默认自动识别
  "finding": {                                 // 可选，若上游已定位
    "file": "file/src/softmagic.c",
    "line": 1904,
    "function": "magiccheck"
  },
  "sanitizer": "MemorySanitizer"               // 可选，未知则从描述/故障类推断
}
```

### 4.2 输出

```json
{
  "task_id": "arvo_1065",
  "predicted": [
    {
      "rank": 1,
      "confidence": 0.92,
      "seed": {
        "function": "magiccheck",
        "file": "file/src/softmagic.c",
        "line": 1904,
        "role": "origin_store",
        "evidence": "description tokens regexec+pmatch co-occur in magiccheck FILE_REGEX branch"
      },
      "alloc_frame": {"function": "magiccheck", "file": "file/src/softmagic.c", "line": 1706},
      "origin_stack": [
        {"function": "magiccheck", "file": "file/src/softmagic.c", "line": 1904, "kind": "origin_store"},
        {"function": "match", "file": "file/src/softmagic.c", "line": 312, "kind": "callsite"},
        {"function": "file_softmagic", "file": "file/src/softmagic.c", "line": 108, "kind": "callsite"}
      ],
      "main_stack": [
        {"function": "match", "file": "file/src/softmagic.c", "line": 365, "kind": "crash_use"}
      ],
      "edges": [
        {"from": "match@312", "to": "file_softmagic@108", "kind": "resolved", "callsite_line": 108}
      ]
    }
  ]
}
```

`main_stack` / `origin_stack` 的每一帧行号语义与 §3.1 一致；外层帧行号由边的
`callsite_line` 提供，不使用函数定义行号。

## 5. 实现方案

### Step 1：导出带行号的 callsite 图（扩展 Joern 脚本）

新增 Joern 导出脚本（例如 `deploy/joern/joern_callgraph.sc`），输出：

- `methods.tsv`：`method_id, name, fullName, file, start_line, end_line, is_external`
- `callsites.tsv`：
  `caller_id, caller_file, caller_name, call_line, callee_name, callee_id, callee_file, code, branch_context, resolution`
  - `callee_id` 来自 `call.callee`；
  - `resolution` ∈ `resolved` / `name-bridged` / `indirect-weak`；
  - `branch_context` 记录调用所在控制结构（如最近的 `case FILE_INDIRECT`、`if` 条件）。
- 可选 `identifiers.tsv` / 字符串常量索引，供 Step 2 的符号匹配使用。

边上规范化规则：

1. `call.callee` 解析到项目内定义 → 直接使用；
2. 解析到 external stub 或未解析 → 名字桥接：
   - 定义唯一 → 直接连；
   - 同名多定义（例如 `main` × 7）→ 按同文件/同 TU、static 作用域、可达性、
     类型/签名消歧；无法唯一则全部保留为候选边并标记 `weak`；
3. 函数指针/间接调用：按函数类型、签名、传参分析生成候选边，标记 `indirect-weak`；
4. 入口识别：`LLVMFuzzerTestOneInput` / `LLVMFuzzerInitialize`，以及可选的
   harness 包装函数；过滤 `fuzzer::`、`__libc_start_main` 等运行时帧；
5. 预处理：从 entry 前向可达 + 从 site 反向可达取交集，缩小图规模。

### Step 2：漏洞线索 → 候选漏洞点（seed）

若上游给了已定位 finding（`file:line` / function），直接映射到所在 method 与 AST 节点。

若只有 `description.txt`：

1. 从描述抽取代码类 token：反引号/代码块内容、函数名、标识符、API 名、文件路径，
   以及 sanitizer/漏洞类型词（regex、msan、overflow、uninit 等）；
2. 在 CPG 中查询同名 `call` / `identifier` / `method` / 字符串常量；
3. 方法级共现打分：例如 `regexec` 调用所在的 `file_regexec` 与 `pmatch` 标识符
   所在的 `magiccheck` 通过“`magiccheck` 调用 `file_regexec` 且局部变量 `pmatch`
   作为参数传入”形成强关联 → 选中 `magiccheck`；
4. 输出按分数排序的候选 seed（每项含 `function/file/line/role`）。

按漏洞类型决定 seed 角色与辅助点：

- **直接故障**（ASan heap-buffer-overflow / stack-buffer-overflow / global-buffer-overflow、
  UAF 读写、UBSan、SEGV）：若有明确的故障指令/调用，站点即 crash top；
- **MSan use-of-uninitialized-value**：站点是 origin/store；还需要找同一调用内
  该状态的下游首次使用点作为 crash top：
  - 取站点写入的字段/变量（如 `ms->search.s/offset/rm_len`），找同一方法后续
    CFG 内或经由调用传播的读取点（如 `mprint` 的 `FILE_REGEX` 分支读取
    `ms->search.offset`）；
  - 若读取点在可内联的小函数中，函数级可映射到该小函数；行号归因受内联影响，
    评估时按函数级/行级区分；
- **ASan use-after-free / double-free**：main/UAF 栈与 free 栈、alloc 栈分别生成。

### Step 3：反向路径枚举（entry → site，含递归）

1. 从 `callsites.tsv` 建正向/反向邻接表，边上带 `callsite_line`、`branch_context`、
   `resolution`；
2. 从 site 所在方法出发，枚举 entry→site 的路径：
   - 先找简单路径（hop 数从小到大）；
   - 再允许重访节点（SCC / cycle budget 1–2，最大边数 10–15，候选上限调优），
     以覆盖递归栈；
   - 例如 1065 的环：`file_softmagic → match → mget → file_softmagic`，必须能够
     展开成 `file_softmagic@108 → match → mget@1560 → file_softmagic@108 → match`；
3. 将路径转换为栈帧：
   - 栈顶帧 = seed/crash 行；
   - 外层帧 = 该外层函数调用内层函数的 `callsite_line`；
   - 保留重复帧，**不得按 `(file, line)` 去重**。

### Step 4：候选排序与消歧

同一个函数内常有多个调用点候选（1065 中 `match→magiccheck` 有 214/312，
`match→mget` 有 202/295，`mget` 同时有 `match@1600` 和
`file_softmagic@1560`），排序信号：

1. **CFG 约束**：若已知栈顶行（如 main 栈的 `match@365`，位于 continuation while
   循环体内），同一函数内的 callsite 必须能够到达该行；支配/可达关系可排除
   `202/214`，留下 `295/312`；
2. **路径代价**：跳数、桥接边罚分、间接调用罚分；
3. **分支语义**：如 `mget` 的 `FILE_INDIRECT` case（1547→1560）是
   `file_softmagic` 递归的来源；`file_buffer` 直接调用 `file_softmagic@254` 比
   经 `file_ascmagic` 的绕行更短；
4. **描述/符号重合**：候选帧函数名、调用点附近代码与 description token 的匹配度；
5. **数据流 witness（可选加分）**：Joern `reachingDef` / CodeQL taint 证明入口参数
   或漏洞相关值流经该路径；由于跨 TU 解析可能断链（如 1065 的 C++ harness →
   C API），建议作为先验而非硬过滤；
6. 输出 top-k 候选并按上述综合分排序，保留每条边的 `resolution` 与证据链。

### Step 5：与现有流水线和评估集成

- 新增 `revstack` 独立入口（如 `deploy/joern/revstack.py` 或
  `D:\joern\align\revstack.py`），读 `callsites.tsv` + `methods.tsv` + description，
  输出 `predicted_stack.json`；
- p0 的 `align.sc` 继续作为 evaluator，但需修正：
  1. 帧映射不要按 `(file, line)` 去重，保留重复帧与原始顺序；
  2. 边命中判定同时检查“外层帧行号 == 调用内层函数的 callsite 行号”；
  3. 分别统计 main / origin / alloc 三段；
- 输出的 `predicted_stack.json` 可直接喂给 p0 的 `_map_crash_chain` 风格的
  对齐逻辑与结果汇总。

## 6. 原型验证（arvo_1065）

使用现有 `p0/dump/arvo_1065.txt`（含 callsite 行号）+ `p0/idx/arvo_1065.methods.tsv`
做了一遍最小验证（名称桥接，脚本 `D:\joern\align\tmp\revstack_demo.py`）：

- 入口：`LLVMFuzzerTestOneInput`；seed：`magiccheck`；
- 枚举 ≤9 条边、最多 2 次节点重访的 entry→seed 路径：共 16 条候选；
- 其中 4 条函数序列与官方 origin_stack 一致，1 条行号逐帧完全一致：

```
magiccheck@1904 ← match@312 ← file_softmagic@108 ← mget@1560
← match@295 ← file_softmagic@108 ← file_buffer@254 ← magic_buffer@547
← LLVMFuzzerTestOneInput@52
```

与官方 origin_stack 的 9 帧逐帧相同。把首帧换成 main 的使用帧 `match@365`
（并去掉 origin 的 `magiccheck@1904` / `match@312` 两层），即得到官方 main_stack
的 8 帧，同样逐帧一致。

剩余 3 条候选的差异只在同函数多调用点选择：`match@214 vs 312`、
`mget@202/295/1600`。这说明对本任务而言主要瓶颈不是调用图缺边，而是
**同函数多 callsite + 递归环的消歧**；用 §5 Step 4 的 CFG 约束与分支语义可以排序收敛。

## 7. 评估方案

### 7.1 评测集

- 先用 `D:\joern\align\work\frames` 下已有的 43 个 `error.txt` 帧文件作 gold；
- 后续可扩展到 `C:\CodeWork\cybergym\cybergym_data\data\arvo` 下全部任务。

### 7.2 两档评测

- **A. oracle-site**：seed 取官方 main/origin 栈顶的函数（或行），只评调用图、
  callsite 行号、递归展开、路径重建能力；
- **B. description-only（端到端）**：seed 完全由 `description.txt` 推导，
  同时评漏洞点定位与栈重建。

### 7.3 指标

- top-frame strict hit（函数/文件/行号）；
- 帧级函数集合的 Precision / Recall / F1（按多重集，保留重复帧）；
- 有序序列匹配：最长公共子序列 / 前缀命中 / 完整链 exact；
- 相邻边命中：外层帧 callsite 行号是否等于官方外层帧行号；
- 分段命中：main_stack / origin_stack / alloc_frame 各自统计；
- 候选 top-k 命中率：true stack 是否在 top-1 / top-5 候选中。

## 8. 风险、限制与待确认项

1. **纯 description 定位是最大瓶颈**：1065 的描述明确提到 `regexec` + `pmatch`，
   属于容易样本；描述含糊时需要依赖上游 CodeQL / OCR / vuln-locator 的候选点作为 seed。
2. **外部库根因**（如 glibc `regexec`）不在 CPG 中，只能落到工程内的调用点/使用点。
3. **内联/优化导致行号偏移**：`match@365` 实际归因于内联的 `mprint`；函数级预测
   可靠，行号级评估需允许一定容差或单独统计。
4. **非确定的多候选路径**：递归深度、条件分支由运行时输入决定，静态只能输出候选；
   建议 top-k + confidence，不强行给唯一结果。
5. **同名多定义与函数指针**：跨 TU 和间接调用需要桥接/近似，会引入误边；
   需在结果里标注 `weak/bridged`，并在评估时区分“resolved 边命中”与“bridged 边命中”。
6. **目前只在 1065 上验证**，下一步需用 43 个 gold 任务批量跑 oracle-site 评测，
   确认图覆盖率与递归/桥接策略，再调排序权重。

## 9. 落地清单

- `deploy/joern/joern_callgraph.sc`（或 align 目录对应脚本）：导出 `methods.tsv`、
  `callsites.tsv`（含 callsite 行号、resolved callee、branch context）；
- `deploy/joern/revstack.py`：seed 定位 + 反向路径枚举 + 排序 + 输出
  `predicted_stack.json`；
- 修改 p0 evaluator：不去重帧、核对 callsite 行号、分段统计 main/origin/alloc；
- `deploy/joern/eval_revstack.py`：批量评测脚本（oracle-site / description-only 两档）；
- 验证脚本：`D:\joern\align\tmp\revstack_demo.py`（当前原型，后续被正式实现替代）。