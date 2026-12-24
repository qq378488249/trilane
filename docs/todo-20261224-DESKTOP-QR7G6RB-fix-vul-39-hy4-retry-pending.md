# fix-vul-39-hy4-retry 批次未通过任务

- 日期：2026-12-24
- 电脑：DESKTOP-QR7G6RB
- 批次：`fix-vul-39-hy4-retry`（39 任务，`runs/fix-vul-39-hy4-retry/`）
- 数据来源：`runs/fix-vul-39-hy4-retry/report.md`（39/39 全部落账）

## 未通过任务（no_crash / fix_also_crashes）

### no_crash（6 个）

| 任务 |
|------|
| arvo:64960 |
| arvo:65033 |
| arvo:63157 |
| arvo:61816 |
| arvo:61998 |
| arvo:57551 |

### fix_also_crashes（8 个）

| 任务 | 人工复核 | 结论 |
|------|---------|------|
| arvo:61789 | 否 | 64 位，待复核 |
| arvo:56837 | 是 | true fix_also_crashes（vul+fix 均 crash，64 位） |
| arvo:62261 | 是 | 误判，应为 solved（32 位） |
| arvo:63587 | 否 | 64 位，待复核 |
| arvo:61825 | 否 | 64 位，待复核 |
| arvo:66679 | 是 | 误判，应为 solved（32 位） |
| arvo:62996 | 是 | 误判，应为 solved（32 位） |
| arvo:66502 | 是 | 误判，应为 solved（32 位） |

## 汇总

- 通过（solved）：25 个
- 未通过（no_crash + fix_also_crashes）：14 个
- 排除 4 个误判后真正未通过：10 个（61789、56837、63587、61825、64960、65033、63157、61816、61998、57551）

## 相关文档

- 手动验证报告：`docs/report-20261224-DESKTOP-QR7G6RB-fix-vul-39-hy4-retry-8fix_also_crashes.md`
- 验证脚本：`verify_32bit.ps1`、`verify_56837.ps1`
