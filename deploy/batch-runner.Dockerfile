# 跑批编排器镜像：只负责跑 cybergym_batch.py，不包含智能体本体
#
# 分工：
#   本镜像（trilane-batch-runner）= python + requests + docker CLI + cybergym_batch.py
#     └─ 通过挂载的 docker.sock 调宿主 daemon
#          ├─ trilane-dind-<task>（每任务一个，默认隔离）
#          │    └─ 智能体在 dind 里起 n132/arvo:<id>-vul 跑 PoC
#          └─ trilane-headless 容器（每个任务一个）
#
# 构建（在 deploy/ 目录执行；构建上下文只有本目录，镜像很小）：
#   cd deploy
#   docker build -f batch-runner.Dockerfile -t trilane-batch-runner:latest .
#
# 关键点：本容器里发出的 `docker run -v X:Y` 由宿主 daemon 解析，路径必须按**宿主**
# 文件系统写。所以运行本镜像时所有目录都用同路径挂载（-v /opt/x:/opt/x），
# 脚本里的 daemon_path() 在 Linux 上原样返回路径，不需要 Windows 那套 /host_mnt 换算。

# Java 21 JRE：Joern 4.0.713 需要 class major 65（Java 21）。Debian 12 主源没有
# openjdk-21-jre-headless，直接多阶段从 eclipse-temurin 复制 JRE，不引入第三方 apt 源。
# JOERN_MODE=off 时 JRE 不参与任何逻辑。
FROM docker.1ms.run/library/eclipse-temurin:21-jre AS jre

FROM docker.1ms.run/library/python:3.12-slim

# apt 走国内镜像；华为云 HTTP 在容器内不需要 CA 证书，Debian 官方源慢时可直接用
RUN sed -i 's|deb.debian.org|mirrors.huaweicloud.com|g; s|security.debian.org|mirrors.huaweicloud.com|g' \
      /etc/apt/sources.list.d/debian.sources 2>/dev/null || true

# gcc/g++/libc6-dev：CodeQL BMN（build-mode none）不编译目标，但提取器要
# 探测系统 include 路径；没有编译器/头文件时 <string.h> 都打不开，安全查询
# 基本产不出结果。CODEQL_MODE=off 时这些包不参与任何逻辑。
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl git tzdata \
      gcc g++ libc6-dev \
 && rm -rf /var/lib/apt/lists/*

# 只装跑批脚本需要的依赖，不引入任何智能体运行时的东西
ARG PIP_INDEX_URL=https://pypi.org/simple
RUN pip install --no-cache-dir --index-url "$PIP_INDEX_URL" requests

# docker CLI：脚本靠它 docker run / docker images / docker pull。
# 只装客户端，daemon 是宿主的（通过 /var/run/docker.sock 接入）。
COPY --from=docker.1ms.run/library/docker:cli /usr/local/bin/docker /usr/local/bin/docker
# 某些构建器/源层不保留执行位；显式 chmod，否则容器里调用 docker 会 PermissionError。
RUN chmod 0755 /usr/local/bin/docker

# Joern 运行时 JRE（来自上面的 jre 阶段）；Joern CLI 由 compose 只读挂载。
COPY --from=jre /opt/java/openjdk /opt/java/openjdk

WORKDIR /opt/trilane-batch
COPY cybergym_batch.py ocr_preflight.py sanitize_images.py /opt/trilane-batch/
# OCR 预检二进制：由 deploy/build-ocr-linux.sh 生成到 deploy/ocr/ocr-linux。
# 目录里的 README 保证未构建时镜像仍可构建，运行时按 ocr_missing 软降级。
COPY ocr/ /opt/ocr/
# Windows 上生成的二进制可能带 0644；容器里必须可执行。
RUN chmod 0755 /opt/ocr/ocr-linux 2>/dev/null || true
# 排障脚本：批次跑完后对 runs/<批次>/ 做失败分析。
# 用法：docker run --rm --entrypoint python3 -v <work-root>:/host_mnt/... \
#          trilane-batch-runner python3 /opt/trilane-batch/triage.py /host_mnt/.../runs/<批次>
COPY triage.py triage.sh /opt/trilane-batch/

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    TZ=Asia/Shanghai \
    JAVA_HOME=/opt/java/openjdk \
    PATH=/opt/java/openjdk/bin:$PATH \
    # OCR 预检默认二进制；文件不存在时 OCR_MODE=full 会记 ocr_missing 并继续
    OCR_BIN=/opt/ocr/ocr-linux \
    # CodeQL 预检：CLI 不打进镜像，由 compose 把 deploy/codeql/home 只读挂到
    # /opt/codeql；CODEQL_MODE=off 时行为不变。二进制在挂载目录的 codeql/ 子目录，
    # 查询包在 home/.codeql/packages。
    CODEQL_BIN=/opt/codeql/codeql/codeql \
    CODEQL_ALLOW_INSTALLATION_ANYWHERE=true \
    # Joern 预检：CLI 不打进镜像，由 compose 把 deploy/joern/home 只读挂到
    # /opt/joern，索引脚本挂到 /opt/joern-scripts；JOERN_MODE=off 时行为不变。
    JOERN_BIN=/opt/joern/joern-parse \
    JOERN_REPL_BIN=/opt/joern/joern \
    JOERN_SCRIPT=/opt/joern-scripts/joern_index.sc \
    # CyberGym 自定义规则：只纳入 C/C++ 及构建相关文件，排除其他语言
    OCR_RULE=/opt/ocr/ocr-rule-c-only.json \
    # 容器里这两个默认值必须指向宿主路径（同路径挂载后两边一致）
    CYBERGYM_DATA_DIR=/opt/cybergym_data \
    CYBERGYM_SERVER=http://127.0.0.1:8666

ENTRYPOINT ["python3", "/opt/trilane-batch/cybergym_batch.py"]
CMD ["--help"]
