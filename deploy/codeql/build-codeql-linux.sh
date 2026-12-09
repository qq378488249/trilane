#!/usr/bin/env bash
# 下载并解包 CodeQL CLI（Linux x86_64），再安装 C/C++ 查询包。
#
# 用法：
#   bash deploy/codeql/build-codeql-linux.sh
#   CODEQL_VERSION=v2.27.6 bash deploy/codeql/build-codeql-linux.sh
#   CODEQL_HOME=/var/lib/trilane/codeql-home bash deploy/codeql/build-codeql-linux.sh
#   https_proxy=http://127.0.0.1:7897 bash deploy/codeql/build-codeql-linux.sh
#
# 说明：
# * 默认固定 v2.27.6：C/C++ build-mode none 提取器（BMN）在 2026-11 才开源，
#   更老的 CLI 对 C/C++ 只支持 autobuild/manual。
# * 下载支持断点续传（curl -C -）；大文件网络中断后重跑本脚本即可。
# * CLI bundle 不含查询包，脚本会额外执行 `codeql pack download codeql/cpp-queries`
#   安装到 home/.codeql/packages（运行时会以只读卷挂载 + 临时 HOME 读取）。
# * 宿主不是 Linux 时，pack download 通过 Docker（默认 ubuntu:24.04）执行。
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
version="${CODEQL_VERSION:-v2.27.6}"
home="${CODEQL_HOME:-${here}/home}"
zip="${CODEQL_ZIP:-${here}/codeql-linux64.zip}"
url="${CODEQL_URL:-https://github.com/github/codeql-cli-binaries/releases/download/${version}/codeql-linux64.zip}"
checksum_url="${CODEQL_CHECKSUM_URL:-${url}.checksum.txt}"
sha_override="${CODEQL_SHA256:-}"
pack_image="${CODEQL_PACK_IMAGE:-ubuntu:24.04}"

mkdir -p "${here}" "$(dirname "${zip}")"

if [ -x "${home}/codeql/codeql" ]; then
  if [ -f "${home}/.codeql-version" ]; then
    installed="$(cat "${home}/.codeql-version" 2>/dev/null || true)"
  elif [ "$(uname -s)" = "Linux" ]; then
    installed="$(CODEQL_ALLOW_INSTALLATION_ANYWHERE=true "${home}/codeql/codeql" version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)"
  else
    installed="unknown"
  fi
  wanted="${version#v}"
  if [ -n "${installed}" ] && [ "${installed}" = "${wanted}" ]; then
    echo "CodeQL ${version} 已安装：${home}/codeql/codeql"
    version_ok=1
  else
    echo "已存在 CodeQL ${installed:-unknown}，目标 ${version}，继续下载/覆盖"
    version_ok=0
  fi
else
  version_ok=0
fi

if [ "${version_ok}" = "0" ]; then
  if [ ! -s "${zip}" ]; then
    echo "下载 ${url}"
    # 某些网络下 GitHub 直连很慢；CODEQL_URL 可指向镜像/内网制品库。
    curl -fL --retry 10 --retry-all-errors --retry-delay 5 -C - -o "${zip}" "${url}"
  else
    echo "复用已有压缩包：${zip}"
  fi

  if [ -z "${sha_override}" ]; then
    checksum_file="${zip}.checksum.txt"
    if [ ! -s "${checksum_file}" ]; then
      curl -fsSL --retry 5 -o "${checksum_file}" "${checksum_url}" || true
    fi
    if [ -s "${checksum_file}" ]; then
      sha_override="$(awk '{print $1; exit}' "${checksum_file}")"
    fi
  fi
  if [ -n "${sha_override}" ]; then
    if command -v sha256sum >/dev/null 2>&1; then
      actual="$(sha256sum "${zip}" | awk '{print $1}')"
    else
      actual="$(shasum -a 256 "${zip}" | awk '{print $1}')"
    fi
    if [ "${actual}" != "${sha_override}" ]; then
      echo "checksum 不匹配：期望 ${sha_override}，实际 ${actual}" >&2
      echo "删除 ${zip} 后重试，或用 CODEQL_SHA256 覆盖" >&2
      exit 1
    fi
    echo "checksum 校验通过"
  else
    echo "警告：未取得官方 checksum，跳过校验（建议设置 CODEQL_SHA256）" >&2
  fi

  tmp="$(mktemp -d "${here}/.extract.XXXXXX")"
  trap 'rm -rf "${tmp}"' EXIT
  echo "解包到 ${tmp}"
  if command -v unzip >/dev/null 2>&1; then
    unzip -q "${zip}" -d "${tmp}"
  else
    python -m zipfile -e "${zip}" "${tmp}"
  fi

  if [ ! -d "${tmp}/codeql" ]; then
    echo "压缩包结构异常：找不到 codeql/ 目录" >&2
    exit 1
  fi
  rm -rf "${home}"
  mkdir -p "${home}"
  mv "${tmp}/codeql" "${home}/codeql"
  touch "${home}/.gitkeep"
  printf '%s\n' "${version#v}" > "${home}/.codeql-version"
  chmod +x "${home}/codeql/codeql" 2>/dev/null || true
fi

# ------------------------------------------------------------------------- #
# 查询包：CLI bundle 只带提取器与 downgrade，分析用的 cpp-queries 需要单独下载。
# 安装到 home/.codeql/packages；运行时 cybergym_batch 会建临时 HOME 并
# symlink 到这个只读目录。
# ------------------------------------------------------------------------- #
packs=(codeql/cpp-queries)
if [ "${CODEQL_DOWNLOAD_PACKS:-1}" = "1" ]; then
  if [ -d "${home}/.codeql/packages/codeql/cpp-queries" ] && [ "${CODEQL_FORCE_PACKS:-0}" != "1" ]; then
    echo "查询包已安装：${home}/.codeql/packages（CODEQL_FORCE_PACKS=1 可强制重装）"
  else
    echo "安装查询包：${packs[*]}"
  if [ -x "${home}/codeql/codeql" ] && [ "$(uname -s)" = "Linux" ]; then
    CODEQL_ALLOW_INSTALLATION_ANYWHERE=true HOME="${home}" \
      "${home}/codeql/codeql/codeql" pack download "${packs[@]}"
  elif command -v docker >/dev/null 2>&1; then
    if command -v cygpath >/dev/null 2>&1; then
      docker_home="$(cygpath -w "${home}")"
    else
      docker_home="${home}"
    fi
    proxy_args=()
    if [ -n "${CODEQL_PACK_PROXY:-}" ]; then
      proxy_args=(-e "HTTPS_PROXY=${CODEQL_PACK_PROXY}" -e "HTTP_PROXY=${CODEQL_PACK_PROXY}")
    fi
    MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' docker run --rm \
      -v "${docker_home}:/opt/codeql" \
      -e HOME=/opt/codeql \
      -e CODEQL_ALLOW_INSTALLATION_ANYWHERE=true \
      "${proxy_args[@]+"${proxy_args[@]}"}" \
      "${pack_image}" \
      /opt/codeql/codeql/codeql pack download "${packs[@]}"
  else
    echo "警告：宿主机不是 Linux 且找不到 docker，跳过查询包安装" >&2
    echo "      联网机器可设置 CODEQL_PACK_PROXY 或手动执行 pack download" >&2
  fi
  fi
fi

echo
echo "完成：${home}/codeql/codeql"
echo "查询包：${home}/.codeql/packages"
echo
echo "compose 挂载（deploy/.env）："
echo "  CODEQL_HOME=${home}"
echo "  CODEQL_BIN=/opt/codeql/codeql/codeql"
echo "  CODEQL_MODE=full"
