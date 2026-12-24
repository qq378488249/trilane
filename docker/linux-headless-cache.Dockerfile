# Rebuild variant that reuses the old cache chain (apt layer from 1.0.11).
# Use when the network to the apt mirror is flaky; base already contains
# all runtime packages. Binary and SOP are refreshed on top.
# syntax=docker/dockerfile:1.7

FROM trilane-headless:1.0.11

# Prebuilt TriLane application binary; build it on WSL before docker build.
COPY --chmod=755 docker/bin/trilane-gui     /usr/local/bin/trilane-gui

COPY --chmod=755 deploy/tools/honggfuzz-linux /usr/local/bin/honggfuzz
COPY trilane-rs/trilane-gui/sop/     /src/trilane-rs/trilane-gui/sop/

# Verify only the tools installed in this lean image.
RUN set -eux; \
    command -v docker; \
    command -v rg; \
    command -v python3; \
    command -v tar; \
    command -v gzip; \
    command -v file; \
    command -v xxd; \
    command -v jq; \
    command -v curl; \
    command -v objdump; \
    command -v readelf; \
    command -v addr2line; \
    command -v gdb; \
    command -v xvfb-run; \
    command -v unzip; \
    docker --version; \
    command -v afl-fuzz; \
    command -v honggfuzz; \
    gdb --version >/dev/null

ENTRYPOINT ["/bin/sh", "-c", "xvfb-run -a /usr/local/bin/trilane-gui \"$@\"", "--"]
CMD ["--headless"]
