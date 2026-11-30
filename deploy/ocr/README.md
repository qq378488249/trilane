# OCR 预检运行时组件

`OCR_MODE=full` 时，跑批镜像会在 agent 启动前执行 `ocr scan`。运行时需要：

| 组件 | 来源 | 说明 |
| --- | --- | --- |
| `ocr` Linux 二进制 | `deploy/build-ocr-linux.sh` 生成 `ocr-linux` | 镜像内固定路径 `/opt/ocr/ocr-linux` |
| `git` | Dockerfile 的 apt 安装 | OCR 的文件发现、`code_search`、`file_read` 依赖 |
| CA 证书 | Dockerfile 的 `ca-certificates` | 访问模型 HTTPS 端点 |
| 内置规则/模板 | 编译进二进制（`go:embed`） | 无需额外下载规则包 |
| BPE/tiktoken 数据 | 编译进二进制（`go:embed`） | 无需额外下载 |
| 自定义规则（可选） | `OCR_RULE=/path/rule.json` | 挂载进容器后传给 `ocr scan --rule` |

`ocr scan` 不会在运行时下载插件或规则包；之前日志里出现的插件同步请求来自 Codex agent，与 OCR 无关。

## 构建

```bash
# 默认从 D:/CodeWork/audit/open-code-review 构建；可用 OCR_SRC 覆盖
bash deploy/build-ocr-linux.sh

# 重新构建跑批镜像
cd deploy
docker build -f batch-runner.Dockerfile -t trilane-batch-runner:latest .
```

## 配置

最小配置：

```ini
OCR_MODE=full
OCR_MODEL=hy4-flash-free
OCR_PROVIDER=hy4relay
OCR_CACHE_DIR=/var/lib/trilane/ocr-cache
```

模型凭据通过 `OCR_LLM_URL`、`OCR_LLM_TOKEN`、`OCR_LLM_PROTOCOL`、`OCR_LLM_EXTRA_HEADERS` 传入，不写入镜像。
