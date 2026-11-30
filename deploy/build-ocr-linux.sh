#!/usr/bin/env bash
# 构建 Linux/amd64 的 ocr 二进制，输出到 deploy/ocr/ocr-linux。
#
# 用法：
#   bash deploy/build-ocr-linux.sh
#   OCR_SRC=/path/to/open-code-review bash deploy/build-ocr-linux.sh
#
# 依赖：宿主 docker；首次构建会下载 Go 模块。
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
src="${OCR_SRC:-D:/CodeWork/audit/open-code-review}"
out="${here}/ocr"
builder="${OCR_BUILDER_IMAGE:-docker.1ms.run/library/golang:1.25}"
goproxy="${GOPROXY:-https://goproxy.cn,direct}"

if [ ! -f "${src}/go.mod" ]; then
  echo "找不到 OCR 源码：${src}（用 OCR_SRC 指定 open-code-review 目录）" >&2
  exit 1
fi

mkdir -p "${out}"
echo "building ocr-linux from ${src} ..."
MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' docker run --rm \
  -v "${src}:/src:ro" \
  -v "${out}:/out" \
  -w /src \
  -e CGO_ENABLED=0 \
  -e GOOS=linux \
  -e GOARCH=amd64 \
  -e GOPROXY="${goproxy}" \
  "${builder}" \
  go build -trimpath -ldflags "-s -w" -o /out/ocr-linux ./cmd/opencodereview

chmod +x "${out}/ocr-linux" 2>/dev/null || true
ls -lh "${out}/ocr-linux"
echo "done: ${out}/ocr-linux"
