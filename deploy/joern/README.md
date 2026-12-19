# Joern 预检

`cybergym_batch.py` 在 agent 启动前用 Joern 建 CPG，并从 harness 入口
`LLVMFuzzerTestOneInput` 出发在调用图上做可达性排序，把少量方法线索注入
TASK.md。设计见 `docs/cybergym-joern-preflight-design.md`。

## 文件

- `joern_index.sc`：Joern 索引脚本，读取 CPG 导出 `files.tsv` / `methods.tsv` /
  `calls.tsv`（含 `call_line` 第 4 列）。
- `joern_align.py`：阶段 0 对齐率统计脚本（离线验证用）。
- `build-joern-linux.sh`：下载固定版本 Joern CLI 到 `home/`（`home/` 不入库）。

## 构建

```bash
bash deploy/joern/build-joern-linux.sh
```

产物：`deploy/joern/home/`，compose 只读挂到 `/opt/joern`；脚本目录
`deploy/joern` 只读挂到 `/opt/joern-scripts`。

## 运行

镜像 `trilane-batch-runner` 已内置 Java 21 JRE。默认 `JOERN_MODE=off`，需要时
在 `.env` 设 `JOERN_MODE=full`、`JOERN_SCOPE=full|stack`，并配置
`JOERN_HOME` / `JOERN_SCRIPTS_DIR`。

c2cpg 4.0.713 默认会跳过名为 `test`/`tests`/`CMakeFiles` 的目录（以及隐藏目录），
且没有可关闭的 CLI 参数。设 `JOERN_INCLUDE_TESTS=1` 后，预检会在临时目录建
symlink staging 视图，把这几类目录改成别名后建 CPG，再在索引 TSV 中映射回原
源码路径；改名的只影响预检内部视图，不动 `task/src`。

宿主手工冒烟（不启动 agent）：

```bash
docker run --rm --entrypoint sh \
  -v "$(pwd)/deploy/joern/home":/opt/joern:ro \
  trilane-batch-runner:latest -c '/opt/joern/joern-parse --version'
```
