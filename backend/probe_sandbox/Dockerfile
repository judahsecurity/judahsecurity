# probe-egress (relay + recording scope proxy) and probe-runner (script and
# shell executor). Build context: backend/. Neither image gets backend code,
# secrets or volumes.
FROM python:3.11-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY probe_sandbox/egress.py probe_sandbox/runner.py /app/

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
# nuclei and ProjectDiscovery's httpx, with the HTTP templates (the others need
# a connection the sandbox does not have). The Python package httpx installs a
# command of the same name, which this replaces. Checksums are the releases'.
ARG NUCLEI_VERSION=3.11.1
ARG PD_HTTPX_VERSION=1.13.1
# nuclei-templates v10.5.4, by commit so that its content cannot change.
ARG NUCLEI_TEMPLATES_COMMIT=e7a2f7f0267cc447568b0463bf398a85685e6793
RUN set -eu; ARCH=$(dpkg --print-architecture); [ "$ARCH" = arm64 ] || ARCH=amd64; \
    mkdir -p /opt/projectdiscovery /opt/nuclei-templates; cd /tmp; \
    for tool in "nuclei $NUCLEI_VERSION" "httpx $PD_HTTPX_VERSION"; do \
      set -- $tool; zip="$1_$2_linux_$ARCH.zip"; \
      base="https://github.com/projectdiscovery/$1/releases/download/v$2"; \
      curl -fsSLO "$base/$zip"; \
      curl -fsSL "$base/$1_$2_checksums.txt" | grep " $zip\$" | sha256sum -c -; \
      python -m zipfile -e "$zip" "/tmp/$1"; \
      install -m 0755 "/tmp/$1/$1" "/opt/projectdiscovery/$1"; \
      echo "$1 $2" > "/opt/projectdiscovery/$1.version"; \
      rm -rf "$zip" "/tmp/$1"; \
    done; \
    curl -fsSL "https://github.com/projectdiscovery/nuclei-templates/archive/$NUCLEI_TEMPLATES_COMMIT.tar.gz" \
      | tar -xz -C /opt/nuclei-templates --strip-components=1 --wildcards \
          '*/http' '*/helpers' '*/.nuclei-ignore'; \
    chmod -R a+rX /opt/projectdiscovery /opt/nuclei-templates
COPY --chmod=0755 probe_sandbox/scanner.sh /usr/local/bin/nuclei
COPY --chmod=0755 probe_sandbox/scanner.sh /usr/local/bin/httpx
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
CMD ["python", "-I", "/app/runner.py"]
