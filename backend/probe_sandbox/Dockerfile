# probe-egress (relay + recording scope proxy) and probe-runner (script and
# shell executor). Build context: backend/. Neither image gets backend code,
# secrets or volumes.
#
# Build args:
#   PYTHON_IMAGE         base image (pin a digest or point at a mirror)
#   PROBE_TOOLBOX        full (default): apt toolbox, ffuf, sqlmap, Chromium;
#                        minimal: Python-only runner (probe scripts and shell
#                        builtins; CI and the live container tests)
#   PROBE_WITH_IPTABLES=1  iptables for transparent capture (PROBE_TRANSPARENT=1)
#   PROBE_WITH_FRIDA     1 (default): hash-pinned frida + frida-tools in the
#                        full toolbox (requirements-frida.txt); 0 leaves them out
ARG PYTHON_IMAGE=python:3.11-slim
FROM ${PYTHON_IMAGE} AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY probe_sandbox/egress.py probe_sandbox/runner.py probe_sandbox/container_backend.py \
     probe_sandbox/safe_regex.py probe_sandbox/traffic_rules_core.py \
     probe_sandbox/mcp_bridge.py probe_sandbox/transparent.py probe_sandbox/kube_backend.py \
     probe_sandbox/adb_proto.py probe_sandbox/adb_shim.py probe_sandbox/never_list.py \
     probe_sandbox/landlock.py probe_sandbox/dns_pin.py probe_sandbox/resolv-pinned.conf /app/

# --- probe-egress: holds the interception CA key; no tools ---------------
FROM base AS egress
RUN pip install --no-cache-dir cryptography==51.0.0 regex==2026.12.2 \
    && useradd --system --no-create-home --uid 10001 egress
CMD ["python", "-I", "/app/egress.py"]

# --- probe-runner: the toolbox model-written commands run in --------------
FROM base AS runner
ARG PROBE_TOOLBOX=full
RUN if [ "$PROBE_TOOLBOX" = "full" ]; then \
      apt-get update \
      && apt-get install -y --no-install-recommends bash curl wget jq ca-certificates \
         nmap proxychains4 netcat-openbsd \
      && rm -rf /var/lib/apt/lists/* \
      && pip install --no-cache-dir httpx==0.25.2 requests==2.34.2 pyjwt==2.15.1 sqlmap==1.10.11; \
    elif [ "$PROBE_TOOLBOX" = "minimal" ]; then \
      pip install --no-cache-dir httpx==0.25.2 requests==2.34.2; \
    else echo "PROBE_TOOLBOX must be full or minimal" && exit 1; fi
ARG FFUF_VERSION=2.1.0
# Fails the build if a downloaded binary does not match the image architecture.
COPY docker/check-binary-arch.sh /usr/local/lib/check-binary-arch.sh
RUN if [ "$PROBE_TOOLBOX" = "full" ]; then \
      ARCH=$(dpkg --print-architecture) \
      && case "$ARCH" in amd64) FFUF_ARCH=amd64 ;; arm64) FFUF_ARCH=arm64 ;; \
           *) echo "unsupported architecture '$ARCH' (amd64 or arm64)" >&2; exit 1 ;; esac \
      && curl -fsSL -o /tmp/ffuf.tgz \
         "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VERSION}/ffuf_${FFUF_VERSION}_linux_${FFUF_ARCH}.tar.gz" \
      && tar -xzf /tmp/ffuf.tgz -C /usr/local/bin ffuf \
      && rm -f /tmp/ffuf.tgz \
      && sh /usr/local/lib/check-binary-arch.sh --arch "$ARCH" --require-elf /usr/local/bin/ffuf; fi
# s2: Frida client tools (frida, frida-ps, frida-trace, ...), every package
# hash-pinned. They reach a device's frida-server only through the ADB broker:
# `adb forward tcp:27042 tcp:27042` (the sandbox adb client) + `frida -H
# 127.0.0.1:27042`, with 27042 in the endpoint's forward_ports.
ARG PROBE_WITH_FRIDA=1
COPY probe_sandbox/requirements-frida.txt /tmp/requirements-frida.txt
RUN if [ "$PROBE_TOOLBOX" = "full" ] && [ "$PROBE_WITH_FRIDA" = "1" ]; then \
      pip install --no-cache-dir --require-hashes --only-binary :all: \
        -r /tmp/requirements-frida.txt; fi \
    && rm -f /tmp/requirements-frida.txt
COPY wordlists/ /opt/wordlists/
# Headless Chromium for sandbox_browser jobs. Browsers live outside any job's
# HOME so every unprivileged workspace uid can run them.
# Debian's chromium package brings every runtime library this Debian release
# needs (Playwright's --with-deps only knows Ubuntu package names and fails on
# trixie), and is the fallback browser if Playwright's own build is missing.
ARG PLAYWRIGHT_VERSION=1.49.1
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers
RUN if [ "$PROBE_TOOLBOX" = "full" ]; then \
      apt-get update \
      && apt-get install -y --no-install-recommends chromium fonts-liberation \
      && rm -rf /var/lib/apt/lists/* \
      && pip install --no-cache-dir "playwright==${PLAYWRIGHT_VERSION}" \
      && (playwright install chromium \
          || echo "WARNING: Playwright Chromium download failed; prowl_browser uses /usr/bin/chromium") \
      && test -x /usr/bin/chromium; fi \
    && mkdir -p /opt/pw-browsers && chmod -R a+rX /opt/pw-browsers
COPY probe_sandbox/prowl_browser.py /usr/local/lib/python3.11/site-packages/prowl_browser.py
# T57: the pinned adb client for jobs with an ADB policy (the runner puts this
# directory first on PATH only for those jobs). It reaches the device only
# through probe-egress's ADB broker. A real adb binary is optional: set
# PROWL_ADB_REAL to its path to use it behind the same broker.
RUN mkdir -p /opt/prowl-adb/bin \
    && printf '#!/bin/sh\nexec python3 -I /app/adb_shim.py "$@"\n' > /opt/prowl-adb/bin/adb \
    && chmod 0755 /opt/prowl-adb/bin/adb
# Transparent capture (PROBE_TRANSPARENT=1) needs iptables in the image; off by
# default. Build with --build-arg PROBE_WITH_IPTABLES=1 to include it.
ARG PROBE_WITH_IPTABLES=0
RUN if [ "$PROBE_WITH_IPTABLES" = "1" ]; then \
      apt-get update && apt-get install -y --no-install-recommends iptables \
      && rm -rf /var/lib/apt/lists/*; fi
CMD ["python", "-I", "/app/runner.py"]
