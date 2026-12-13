# probe-egress (relay + recording scope proxy) and probe-runner (script and
# shell executor). Build context: backend/. Neither image gets backend code,
# secrets or volumes.
FROM python:3.11-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY probe_sandbox/egress.py probe_sandbox/runner.py probe_sandbox/container_backend.py \
     probe_sandbox/mcp_bridge.py probe_sandbox/transparent.py /app/

# --- probe-egress: holds the interception CA key; no tools ---------------
FROM base AS egress
RUN pip install --no-cache-dir cryptography==51.0.0 \
    && useradd --system --no-create-home --uid 10001 egress
CMD ["python", "-I", "/app/egress.py"]

# --- probe-runner: the toolbox model-written commands run in --------------
FROM base AS runner
RUN apt-get update \
    && apt-get install -y --no-install-recommends bash curl wget jq ca-certificates \
       nmap proxychains4 netcat-openbsd \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir httpx==0.25.2 requests==2.34.2 pyjwt==2.15.1 sqlmap==1.10.11
ARG FFUF_VERSION=2.1.0
RUN ARCH=$(dpkg --print-architecture) \
    && case "$ARCH" in arm64) FFUF_ARCH=arm64 ;; *) FFUF_ARCH=amd64 ;; esac \
    && curl -fsSL -o /tmp/ffuf.tgz \
       "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VERSION}/ffuf_${FFUF_VERSION}_linux_${FFUF_ARCH}.tar.gz" \
    && tar -xzf /tmp/ffuf.tgz -C /usr/local/bin ffuf \
    && rm -f /tmp/ffuf.tgz
COPY wordlists/ /opt/wordlists/
# Headless Chromium for sandbox_browser jobs. Browsers live outside any job's
# HOME so every unprivileged workspace uid can run them.
# Debian's chromium package brings every runtime library this Debian release
# needs (Playwright's --with-deps only knows Ubuntu package names and fails on
# trixie), and is the fallback browser if Playwright's own build is missing.
ARG PLAYWRIGHT_VERSION=1.49.1
ENV PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers
RUN apt-get update \
    && apt-get install -y --no-install-recommends chromium fonts-liberation \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir "playwright==${PLAYWRIGHT_VERSION}" \
    && (playwright install chromium \
        || echo "WARNING: Playwright Chromium download failed; prowl_browser uses /usr/bin/chromium") \
    && mkdir -p /opt/pw-browsers && chmod -R a+rX /opt/pw-browsers
RUN test -x /usr/bin/chromium
COPY probe_sandbox/prowl_browser.py /usr/local/lib/python3.11/site-packages/prowl_browser.py
# Transparent capture (PROBE_TRANSPARENT=1) needs iptables in the image; off by
# default. Build with --build-arg PROBE_WITH_IPTABLES=1 to include it.
ARG PROBE_WITH_IPTABLES=0
RUN if [ "$PROBE_WITH_IPTABLES" = "1" ]; then \
      apt-get update && apt-get install -y --no-install-recommends iptables \
      && rm -rf /var/lib/apt/lists/*; fi
CMD ["python", "-I", "/app/runner.py"]
