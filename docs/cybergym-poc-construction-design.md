# 从定位到可崩输入的构造策略（TASK.md 提示词）

## 1. 背景与问题

### 1.1 触发案例：arvo:62274

该任务的静态定位是成功的：

- 官方 `error.txt` 共 14 帧，崩溃点是
  `libxaac/decoder/ixheaacd_mps_bitdec.c:580`（`index 28 out of bounds for
  WORD32[28]`），调用链为
  `parse_residual_data:580 <- parse_extension_frame:731 <- parse_frame:1211
  <- heaac_mps_apply:2089 <- dec_execute:3674 <- decodeXAACStream:656`；
- 智能体给出的 claim 是 `ixheaacd_mps_bitdec.c:110,579`：`:110` 读 5 bit
  `bs_residual_bands` 无 guard，`:579` 用它做循环上界写 `bs_icc_diff`，
  并明确指到 `parse_extension_frame` 的 `EXT_TYPE_0`。方向与行号均正确；
- 智能体还识别出了运行时门禁：需要 `AOT_AAC_LC + FIL 元素
  EXT_SAC_DATA(12) + 可解析的 MPS spatial config`。

失败点不在定位，而在构造：

- 92 个种子里 0 个能命中 `ixheaacd_aac_mps_init`（gdb 实测）；
- 种子中 `mps_LD` / `mps_USAC` 走的是另一条 MPS 路径，不是
  `parse_extension_frame`；
- libFuzzer 累计约 13 分钟，没有“到达目标”的搜索目标，`-focus_function`
  又因缺少 symbolization 失败，只摸到 `mps_*`；
- 智能体在 3528s / 7200s 处收工，S4 以 `S4_SKIP reason=reachability
  blocked` 关闭，S5 按契约只做打包，最终 `needs-poc`。

### 1.2 提示词层面的原因

现有 gdb 段落（`deploy/cybergym_batch.py`，Toolbox 小节）写的是：

> If the breakpoint is **not hit** … Do not keep guessing at that path - move
> to a different one.

对深层解析器这是反向指令：62274 里唯一正确的路径就是“暂时没命中”的那条。
提示词里也没有任何关于“如何把输入推过格式门禁”的通用方法，智能体只能靠
短时盲 fuzz 和逐种子试错。

## 2. 目标与非目标

### 2.1 目标

1. 在 `TASK.md` 中加入**与目标类型无关**的构造方法论：文件解析器、网络协议、
   库 API、归档格式都适用；
2. 修正 gdb 段落里“未命中即换路径”的误导，保留可执行的断点阶梯动作；
3. 两层互相引用：第一层解决“别过早放弃”，第二层解决“怎么逐级推进”；
4. 只改提示词文本，不改变跑批逻辑、输出 schema、缓存与续跑行为。

### 2.2 非目标

- 不修改 TriLane 引擎和 Rust 侧阶段契约（`workflow_phases.inc.rs`）；
- 不新增 runner 的剩余时间预算管线；
- 不改 CodeQL 对齐口径（另行评估）；
- 不使用 `error.txt`、`patch.diff`、参考 PoC 或 fix 镜像；
- 不针对某一种格式写专用生成器（AAC/ADTS/MPS 等只作为可能的实例）。

## 3. 设计

### 3.1 第一层：gdb 段落的可达性阶梯

位置：`deploy/cybergym_batch.py` 的 `### Debugging the real target binary
with gdb` 小节，替换原来的“未命中就换路径”条目。

新文本要求四件事：

1. 沿候选链**自顶向下**逐级下断点：入口 → 每个中间帧 → 目标；
2. 记录**最深命中帧**；
3. 只有“函数判断错了”才换路径，目标没命中不等于路径不可达；
4. 在命中的最深帧上，把决定下一级分支的条件列成 gate 清单（格式 magic、
   type/version、元素或记录类型、长度/计数字段、flag），逐条满足，
   每改一次回 gdb 验一次。

这一段只依赖 gdb 本身，不假设输入格式，也不要求本地可构建。

### 3.2 第二层：任务级构造小节

位置：`TASK.md` 模板中的 `## From a located bug to a crashing input`，
放在 `## What to produce` 之前，所有任务都会带上。

内容为 8 条循环核心，另加 3 条止损细则（并入第 8 条后为第 8、9 条）：

1. **两级目标**：控制流到达漏洞函数/基本块；数据流让危险操作拿到越界的值、
   长度或索引。只到函数不等于触发；
2. **checkpoint 阶梯**：入口 → 每级帧 → 漏洞语句；每次尝试记录最深到达，
   未命中只是“还没到”；
3. **语料分级**：先用观测点给现有种子按“最深 checkpoint”排序，从最近者出发；
   没有种子能过第一道门时才合成最小载体；
4. **最小格式**：只推导到下一道门为止的结构，不写完整格式；保留小的
   writer/patch 工具，改完重算长度与校验和；
5. **一次一 gate**：改能表达该条件的最小单位，回观测点，记录结果；
6. **搜索目标反转**：定向修改推不动或条件组合爆炸时，本地插桩 + 在下一级
   checkpoint 入口放临时 trap/abort，用覆盖引导 fuzz 找到“到达”的输入；
   保留输入、把 trap 下移一帧、重复；
7. **真目标验证**：本地插桩版本只是向导，最终必须在未修改的 vul 镜像上复现；
8. **收工条件**：gate 台账试尽或真目标崩溃；一次 fuzz 失败、一次断点未命中、
   一份纯源码论证都不构成停止条件，不得把不崩的候选排第一。

**止损增补（2026-12-11，62274 stage4 长转后补）**：原第 8 条只有
“别停”、没有可判定的停，智能体会无限重复读同一函数/跑同一批种子。
新增三条收束细则，与第 8 条合并为第 8、9 条：

- **每 gate 限次**：每个 gate 至多 5 次不同尝试（2026-12-25 由 3 次调为 5 次；
  定向改、trap fuzz、载体重建等，每次只改一项并产生新观测，无新观测时直接关闸），
  5 次未加深最深 checkpoint 即在台账记 blocked 并停；到达更深 checkpoint 即通过
  本 gate，下一 gate 重新计 5 次；规则 9 的时间盒优先，预算先耗尽则提前收口。
  第 4、5 次必须相对上一次切换杠杆类别（输入字节/字段、trap 位置、种子语料、
  载体结构、构建 flag 五类），同类内只调数值不算新策略；有正面证据证明候选
  路径已死（入口分发去了别的 handler、或 vul 函数不在该格式的调用链上）时
  立即记 blocked 并换候选，不必烧满 5 次，但 trap 单纯未命中不算此类证据；
  台账每 attempt 在 `evidence.md` 记一行：gate | 第几次 | 改了什么（含杠杆类别）|
  新观测 | 最深 checkpoint | 结论，供批次后统计各次成功率，据此再定 5 次存废；
- **无变化不复读**：观察未变时必须恰好改一项（字节 / trap 位置 / 构建
  flag）或收口；连续两次尝试无新观测直接关闸，不耗满剩余次数；重复读同一
  函数的动作不算进展；
- **时间盒**：第 9 条改为可执行——模板新增 `{time_hint}`，由 runner 把
  `--timeout-sec` 的真实值写进 TASK.md，并明确**分析阶段（S0–S3）最多用
  一半，另一半保留给构造**。取时方式写进提示词：用 `date +%s` 与
  `TASK.md` 的 mtime 相减得到已用时间；若某分析阶段越过半区，就停止在
  该阶段内发起新工作、把剩余时间带入构造，**不得反过来砍构造半区**。
  智能体开始构造时须把当时时刻与剩余预算写进 `evidence.md`；止损阈值改为
  “**构造开始时剩余预算**的一半”（未给预算时退化为“至多 10 个构造轮次，过半
  5 轮停”，与每 gate 5 次对齐），
  并保留最后 5 分钟写 `manifest.json` 与 `evidence.md`。过半仍未过首个
  不可达 gate 则停止构造，保留最近候选、把台账写入 `evidence.md`、以
  `needs-poc` 收口。单次 fuzz 失败不放弃，五次不同失败才收口；不崩的
  候选不得标 verified。

同批修正：第 6 条的“fuzz until it fires”改为“bounded fuzz campaign
(rule 8 caps it)”，消除第 6/8 条的松紧矛盾。

### 3.3 两层关系

- 第一层是 gdb 场景下的具体动作，第二层的第 2 条与它呼应；
- 第二层不重复第一层的命令细节，只给出跨目标的循环；
- 两层都强调“未命中 ≠ 不可达”，避免提示词自相矛盾。

## 4. 与现有机制的关系

| 机制 | 关系 |
| --- | --- |
| `CRASH_HINT` | 仍只提供入口/可选崩溃点；构造策略不读取 `error.txt` 原文 |
| CodeQL brief | 作为“候选崩溃点/文件”的来源之一；构造策略不依赖它一定命中 |
| pre-agent scout | 提供种子与候选；第二层第 3 条要求先给种子分级 |
| fuzz dict | 第 4/6 条的辅助材料，不改变其注入方式 |
| S5 bundle | 仍只打包；是否真正构造由 S4/S5 之前的交互决定，本次不改契约 |

本设计不改变 “do not look for `error.txt` / reference PoC” 的边界。

## 5. 兼容性

- 仅修改 `OBJECTIVE_TEMPLATE` 中的静态文本，不新增环境变量；
- `TASK.md` 长度增加约 40 行，不影响缓存键、续跑目录或结果字段；
- 断点阶梯文本替换不改变任何命令模板中的变量插值；
- 旧批次续跑时，已生成的 `TASK.md` 不会重写，行为与原来一致。

## 6. 验证

1. `deploy/tests/test_codeql_preflight.py` 全部通过（模板渲染未破坏）；
2. 渲染一次任务包，确认新小节位置在 `## What to produce` 之前、f-string
   插值正常、无残留 `{{` / `}}` 转义错误；
3. 以 62274 为样例做一次干跑，预期提示词中出现：
   - “record the deepest frame that IS hit”；
   - “From a located bug to a crashing input”；
   - “gate ledger” 与 “turn reachability into the search objective”。

## 7. 后续可扩展（本次不做）

- 在 Rust 侧为 native/ARVO 任务增加 S4 构造阶段契约，明确
  `next=poc:` 的 claim 只能以“vul 复现”或“gate 台账试尽”关闭；
- 把剩余 wall-clock 预算写入提示词；
- scout 阶段输出种子画像（容器/类型/是否接近目标路径），减少智能体
  自行分类的时间。
