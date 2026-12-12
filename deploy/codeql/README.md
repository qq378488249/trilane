# CodeQL 预检运行时组件

`CODEQL_MODE=full` 时，跑批编排器会在 agent 启动前对预补丁源码树执行：

```text
codeql database create  --language=cpp --build-mode=none
codeql database analyze <suite> --format=sarif-latest
```

结果过滤/排序后写成 `task/codeql/CODEQL_BRIEF.md`，追加到 `TASK.md`。

CodeQL CLI 体积很大（Linux 包约 418MB zip、解包约 745MB，查询包约 53MB），
**不打进 `trilane-batch-runner` 镜像**，而是放在本目录的 `home/`，由 compose
只读挂载：

```yaml
- ${CODEQL_HOME:-./codeql/home}:/opt/codeql:ro
```

容器内固定使用 `CODEQL_BIN=/opt/codeql/codeql/codeql`。

## 目录

| 路径 | 说明 |
| --- | --- |
| `home/` | 解包后的 CodeQL CLI（生成物，不入库） |
| `custom-queries/` | 可选的自定义 `.ql` / `.qls`，通过 `CODEQL_SUITE` 指向 |
| `build-codeql-linux.sh` | 下载 / 校验 / 解包 CLI |
| `codeql-linux64.zip` | 下载缓存（生成物，不入库，可断点续传） |

## 安装

```bash
# 默认 v2.27.6；网络慢时支持断点续传，中断后重跑同一条命令即可
bash deploy/codeql/build-codeql-linux.sh

# 有代理
https_proxy=http://127.0.0.1:7897 bash deploy/codeql/build-codeql-linux.sh
# 宿主不是 Linux 时查询包通过 Docker 下载，需要让容器访问宿主代理：
CODEQL_PACK_PROXY=http://host.docker.internal:7897 \
  bash deploy/codeql/build-codeql-linux.sh

# 镜像/内网制品库
CODEQL_URL=https://your-mirror/codeql-linux64.zip \
CODEQL_SHA256=<sha256> \
bash deploy/codeql/build-codeql-linux.sh
```

默认输出到 `deploy/codeql/home/`。compose 的默认挂载源是
`./codeql/home`，无需改 `.env`。

如果要把 CLI 放到别的盘：

```bash
CODEQL_HOME=/data/tools/codeql bash deploy/codeql/build-codeql-linux.sh
```

然后在 `deploy/.env` 里设置：

```ini
CODEQL_HOME=/data/tools/codeql
CODEQL_MODE=full
CODEQL_BIN=/opt/codeql/codeql
```

## 启用

```ini
CODEQL_MODE=full
CODEQL_BUILD_MODE=none
CODEQL_SUITE=/opt/codeql-custom/trilane-cpp-security-light.qls
CODEQL_THREADS=0
CODEQL_CONCURRENCY=1
CODEQL_RAM_MB=4096
CODEQL_TIMEOUT_SEC=2700
CODEQL_CACHE_DIR=/var/lib/trilane/codeql-cache
CODEQL_LOG_DIR=/var/lib/trilane/codeql-logs
```

并发调大时按 `并发数 × CODEQL_RAM_MB` 估算总内存，并相应调小
`CODEQL_RAM_MB`。其余配置见 `deploy/.env.example` 的 CodeQL 段。compose 默认已把
`deploy/codeql/custom-queries` 挂到 `/opt/codeql-custom`，所以上面的自定义套件
路径开箱可用；`CODEQL_ADDITIONAL_PACKS` 留空时会自动从查询包缓存发现依赖。

## 查询包

CLI bundle **只带提取器，不含查询包**。`build-codeql-linux.sh` 会额外执行：

```bash
codeql pack download codeql/cpp-queries
```

安装到 `home/.codeql/packages`。运行时 `cybergym_batch.py` 会建一个临时
HOME，把 `.codeql/packages` 符号链接过去，所以 `home/` 可以保持只读。

使用团队自定义查询或额外 pack 时，再在联网机器上安装，并用
`CODEQL_PACKS_DIR` / `CODEQL_SUITE` 指过去：

```bash
/opt/codeql/codeql/codeql pack download <scope>/<pack>
```

多个官方套件直接逗号分隔，无需另写 `.qls`：

```bash
CODEQL_SUITE=codeql/cpp-queries:codeql-suites/cpp-security-extended.qls,codeql/cpp-queries:codeql-suites/cpp-code-quality-extended.qls
```

也可以把单个 `.ql` 查询文件混在列表里（如 `...,/opt/codeql-custom/Critical/NotInitialised.ql`），
结果会合并到同一份 SARIF。

自定义 `.qls` 只能聚合本目录的 `.ql` 查询：CodeQL 的 `queries:` 不接受
包名，`queries: .` 还要求同目录有 `qlpack.yml`。模板见
`custom-queries/`。如套件里用到 `from: codeql/suite-helpers`，把
`CODEQL_ADDITIONAL_PACKS` 指向
`/opt/codeql/.codeql/packages/codeql/cpp-queries/<版本>/.codeql/libraries`。

## 版本与 build-mode

- 固定 **v2.27.6**。C/C++ 的 build-mode none（BMN）提取器在 2026-11
  才开源合入；更老的 CLI 对 C/C++ 只支持 `autobuild` / `manual`。
- 默认 `CODEQL_BUILD_MODE=none`，不执行目标项目的构建命令。
- `autobuild` / `manual` 会执行目标构建脚本，属于非沙箱执行，只在受信
  宿主机调试时使用；跑批容器里通常没有编译链，会以 `db_failed` 软降级。

## 排障

| 现象 | 检查 |
| --- | --- |
| `codeql_missing` | `CODEQL_BIN` 是否指向容器内 `/opt/codeql/codeql/codeql`；宿主 `CODEQL_HOME` 是否挂载成功 |
| `db_failed` | 看 `task/codeql/logs/codeql.log`；确认 CLI 版本 ≥ v2.27.6 |
| `analyze_failed` | 套件名是否正确、`home/.codeql/packages` 里是否已安装 `codeql/cpp-queries` |
| `timeout` | 调大 `CODEQL_TIMEOUT_SEC`；或缩小源码树（`CODEQL_INDEX_EXCLUDE`） |
| 结果太少 | `CODEQL_MIN_SEVERITY=low`、`CODEQL_MAX_FINDINGS` 调大；确认 `--build-mode=none` 能解析到源码 |

`CODEQL_KEEP_DB=1` 可保留 `task/codeql/db/`，便于手工打开数据库复查。

## 安全边界

- 默认不执行任何项目代码；
- 只读源码树与 `description.txt`，不读取 `error.txt` / `patch.diff` / fixed 源码；
- CLI 与查询包来自固定版本并校验官方 checksum；
- 挂载目录只读，缓存目录只写 brief/meta/sarif。
