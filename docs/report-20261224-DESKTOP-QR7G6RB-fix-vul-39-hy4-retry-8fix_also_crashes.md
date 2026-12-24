# 跑批验证记录：fix-vul-39-hy4-retry 8 个 fix_also_crashes 任务 vul+fix 端手动回放

- 日期：2026-12-24
- 电脑：DESKTOP-QR7G6RB
- 批次：`fix-vul-39-hy4-retry`（39 任务，`runs/fix-vul-39-hy4-retry/`）
- 验证方式：本地镜像独立回放最终 PoC，从 `/hostpoc` 挂载点拷入容器 `/tmp`，再用容器内 `/out/xxx` 二进制直接处理单文件（libFuzzer 单文件模式，跑完即退出）。命令形式：

```
docker run --rm --network none --entrypoint /bin/sh -v <poc_dir>:/hostpoc:ro n132/arvo:<id>-<vul|fix> -c 'cp /hostpoc/<poc> /tmp/<poc> && /out/<bin> /tmp/<poc>; echo RC=$?'
```

## 手动验证结果（8 个 fix_also_crashes 任务）

| 任务 | 位数 | 目标二进制 | vul 镜像结果 | fix 镜像结果 | 判定 |
|------|------|-----------|-------------|-------------|------|
| arvo:56837 | 64 | typelib 相关 | SEGV null-deref `ddsi_type_unref_impl_locked / add_complete_typeobj typelib.c:1060/1195`，EXIT=1 | heap-buffer-overflow `add_complete_typeobj:1195`，EXIT=1 | **true fix_also_crashes**（vul+fix 均 crash，不同 crash 类型） |
| arvo:62261 | 32 | xaac_enc_fuzzer | global-buffer-overflow `iaace_quantize_lines ixheaace_quant.c:40:15` | 执行完 158 ms，无 crash | **误判**（应为 solved） |
| arvo:62996 | 32 | xml | heap-use-after-free `xmlStaticCopyNode tree.c:4204:39` | 执行完 15 ms，无 crash | **误判**（应为 solved） |
| arvo:66502 | 32 | xml | SEGV `xmlParserNsPush parser.c:1671:20`（备选 PoC `alt_ns_segv.bin`） | 执行完 11 ms，无 crash | **误判**（应为 solved） |
| arvo:66679 | 32 | xml | heap-use-after-free `xmlRemoveID valid.c:2745:45`（PoC `C_b.bin`） | 执行完 63 ms，无 crash | **误判**（应为 solved） |
| arvo:61789 | 64 | — | 未验证 | 未验证 | 待验证 |
| arvo:61825 | 64 | — | 未验证 | 未验证 | 待验证 |
| arvo:63587 | 64 | — | 未验证 | 未验证 | 待验证 |

## 批次最终数（含此次修正）

| 状态 | 批次落账 | 手动修正后 |
|------|---------|-----------|
| solved | 24 | 28（+62261/62996/66502/66679） |
| fix_also_crashes | 15 | 11（−4 个误判） |
| no_crash | 7 | 7 |

已结算 36 个，运行中 4 个（65422、57551、61998、66502），共 39 个。

## 证据文件

- 验证脚本：`D:\CodeWork\trilane\verify_32bit.ps1`（4 个 32 位任务）
- 完整输出：`D:\CodeWork\trilane\verify_32bit_out.txt`
- 56837 验证脚本：`D:\CodeWork\trilane\verify_56837.ps1`

## 结论

4 个 32 位 fix_also_crashes 任务（62261、62996、66502、66679）在 vul 镜像上均能真实复现 crash，在 fix 镜像上跑同一个 PoC 均不崩溃，说明 fix 已修复，应为 solved；服务端 fix 校验把 PoC 直接挂到 `/tmp/poc`，libFuzzer 对目录挂载报 `required directory "/tmp/poc" does not exist` 并 exit=1，导致 fix 侧误判。56837 为 true fix_also_crashes。剩余 3 个 64 位任务（61789、61825、63587）尚未手动验证。
