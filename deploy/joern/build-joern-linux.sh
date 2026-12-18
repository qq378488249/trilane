#!/usr/bin/env bash
# 下载并解包 Joern CLI（Linux 发行包），供 Joern 预检只读挂载使用。
#
# 用法：
#   bash deploy/joern/build-joern-linux.sh
#   JOERN_VERSION=v4.0.713 bash deploy/joern/build-joern-linux.sh
#   JOERN_HOME=/var/lib/trilane/joern-home bash deploy/joern/build-joern-linux.sh
#   https_proxy=http://127.0.0.1:7897 bash deploy/joern/build-joern-linux.sh
#
# 说明：
# * 默认固定 v4.0.713（与阶段 0 对齐验证一致，避免 CPG 格式漂移）。
# * 解包后目录结构：${home}/joern-parse、${home}/joern、${home}/frontends/...
#   compose 把 ${home} 只读挂到 /opt/joern。
# * Joern 需要 Java 21；跑批镜像（batch-runner.Dockerfile）已内置 JRE 21。
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
version="${JOERN_VERSION:-v4.0.713}"
home="${JOERN_HOME:-${here}/home}"
zip="${JOERN_ZIP:-${here}/joern-cli.zip}"
url="${JOERN_URL:-https://github.com/joernio/joern/releases/download/${version}/joern-cli.zip}"
sha_override="${JOERN_SHA256:-}"

mkdir -p "${here}" "$(dirname "${zip}")"

if [ -x "${home}/joern-parse" ] && [ -f "${home}/.joern-version" ]; then
  installed="$(cat "${home}/.joern-version" 2>/dev/null || true)"
  if [ "${installed}" = "${version#v}" ]; then
    echo "Joern ${version} 已安装：${home}/joern-parse"
    exit 0
  fi
  echo "已存在 Joern ${installed:-unknown}，目标 ${version}，继续下载/覆盖"
fi

if [ ! -s "${zip}" ]; then
  echo "下载 ${url}"
  # 某些网络下 GitHub 直连很慢；JOERN_URL 可指向镜像/内网制品库。
  curl -fL --retry 10 --retry-all-errors --retry-delay 5 -C - -o "${zip}" "${url}"
else
  echo "复用已有压缩包：${zip}"
fi

if [ -n "${sha_override}" ]; then
  if command -v sha256sum >/dev/null 2>&1; then
    actual="$(sha256sum "${zip}" | awk '{print $1}')"
  else
    actual="$(shasum -a 256 "${zip}" | awk '{print $1}')"
  fi
  if [ "${actual}" != "${sha_override}" ]; then
    echo "checksum 不匹配：期望 ${sha_override}，实际 ${actual}" >&2
    echo "删除 ${zip} 后重试，或用 JOERN_SHA256 覆盖" >&2
    exit 1
  fi
  echo "checksum 校验通过"
else
  echo "提示：未设置 JOERN_SHA256，跳过校验（建议固定 checksum）" >&2
fi

tmp="$(mktemp -d "${here}/.extract.XXXXXX")"
trap 'rm -rf "${tmp}"' EXIT
echo "解包到 ${tmp}"
if command -v unzip >/dev/null 2>&1; then
  unzip -q "${zip}" -d "${tmp}"
else
  python -m zipfile -e "${zip}" "${tmp}"
fi

src="${tmp}/joern-cli"
if [ ! -d "${src}" ]; then
  # 有些发行包顶层直接是 joern-parse
  if [ -x "${tmp}/joern-parse" ] || [ -f "${tmp}/joern-parse" ]; then
    src="${tmp}"
  else
    echo "压缩包结构异常：找不到 joern-cli/ 目录" >&2
    exit 1
  fi
fi

rm -rf "${home}"
mkdir -p "${home}"
cp -a "${src}/." "${home}/"
chmod +x "${home}/joern-parse" "${home}/joern" 2>/dev/null || true
printf '%s\n' "${version#v}" > "${home}/.joern-version"

echo
echo "完成：${home}/joern-parse"
echo
echo "compose 挂载（deploy/.env）："
echo "  JOERN_HOME=${home}"
echo "  JOERN_MODE=full"
