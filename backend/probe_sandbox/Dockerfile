# probe-egress (relay + recording scope proxy) and probe-runner (script and
# shell executor). Build context: backend/. Neither image gets backend code,
# secrets or volumes. probe-runner also needs the build context "david" (david/,
# set in docker-compose.yml) for David's browser program.
FROM python:3.11-slim@sha256:d53230baf257e695b3d3096b8bfe47bb24ebde171eb74b9d3c5164cf017849cf AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY probe_sandbox/egress.py probe_sandbox/runner.py /app/

# --- probe-egress: holds the interception CA key; no tools ---------------
FROM base AS egress
RUN pip install --no-cache-dir cryptography==51.0.0 \
    && useradd --system --no-create-home --uid 10001 egress
CMD ["python", "-I", "/app/egress.py"]

# --- david-browser: Rust, from david/crates/david-browser ----------------
FROM rust:1.97-slim-bookworm@sha256:2775a09d208ff0d7c1f50490c45b62db929e87ba1dcbc3f2132ac71a704bcdd3 AS browser-build
WORKDIR /src
COPY --from=david Cargo.toml Cargo.lock ./
COPY --from=david crates ./crates
RUN cargo build --release --locked -p david-browser

# --- probe-runner: the toolbox model-written commands run in --------------
FROM base AS runner
RUN apt-get update \
    && apt-get install -y --no-install-recommends bash curl wget jq ca-certificates \
       nmap proxychains4 netcat-openbsd unzip git libpcap0.8 \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir httpx==0.25.2 requests==2.34.2 pyjwt==2.15.1 sqlmap==1.10.11
# Scanner binaries for AGENT_SCANNER_SANDBOX (scanner_sandbox.py), the same
# versions as Dockerfile.scanner, each checked against tool-checksums.sha256.
COPY tool-checksums.sha256 /tools-checksums.sha256
COPY scripts/fetch_verified.sh /usr/local/bin/fetch-verified
RUN chmod +x /usr/local/bin/fetch-verified
ARG FFUF_VERSION=2.1.0
RUN ARCH=$(dpkg --print-architecture) \
    && case "$ARCH" in arm64) FFUF_ARCH=arm64 ;; *) FFUF_ARCH=amd64 ;; esac \
    && fetch-verified \
       "https://github.com/ffuf/ffuf/releases/download/v${FFUF_VERSION}/ffuf_${FFUF_VERSION}_linux_${FFUF_ARCH}.tar.gz" /tmp/ffuf.tgz \
    && tar -xzf /tmp/ffuf.tgz -C /usr/local/bin ffuf \
    && rm -f /tmp/ffuf.tgz
RUN ARCH=$(dpkg --print-architecture) \
    && case "$ARCH" in arm64) PD_ARCH=arm64 ;; *) PD_ARCH=amd64 ;; esac \
    && fetch-verified "https://github.com/projectdiscovery/nuclei/releases/download/v3.12.0/nuclei_3.12.0_linux_${PD_ARCH}.zip" /tmp/nuclei.zip \
    && unzip -o -q /tmp/nuclei.zip nuclei -d /usr/local/bin && rm -f /tmp/nuclei.zip \
    && fetch-verified "https://github.com/projectdiscovery/httpx/releases/download/v1.8.1/httpx_1.8.1_linux_${PD_ARCH}.zip" /tmp/httpx.zip \
    && unzip -o -q /tmp/httpx.zip httpx -d /usr/local/bin && rm -f /tmp/httpx.zip \
    && fetch-verified "https://github.com/projectdiscovery/katana/releases/download/v1.4.0/katana_1.4.0_linux_${PD_ARCH}.zip" /tmp/katana.zip \
    && unzip -o -q /tmp/katana.zip katana -d /usr/local/bin && rm -f /tmp/katana.zip \
    && fetch-verified "https://github.com/projectdiscovery/naabu/releases/download/v2.4.0/naabu_2.4.0_linux_${PD_ARCH}.zip" /tmp/naabu.zip \
    && unzip -o -q /tmp/naabu.zip naabu -d /usr/local/bin && rm -f /tmp/naabu.zip
# Nuclei templates at a fixed commit, v10.5.7 (git checks the content against it). The
# sandbox has no route to GitHub, so nuclei runs with -ud here and -duc.
ARG NUCLEI_TEMPLATES_COMMIT=65c4044bb04335e6f8cb56f1285d7acf62c27776
RUN git init -q /opt/nuclei-templates \
    && git -C /opt/nuclei-templates fetch -q --depth 1 \
       https://github.com/projectdiscovery/nuclei-templates.git ${NUCLEI_TEMPLATES_COMMIT} \
    && git -C /opt/nuclei-templates checkout -q FETCH_HEAD \
    && rm -rf /opt/nuclei-templates/.git \
    && chmod -R a+rX /opt/nuclei-templates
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
# Runs David's browser steps in that Chromium.
COPY --from=browser-build /src/target/release/david-browser /usr/local/bin/david-browser
COPY probe_sandbox/prowl_browser.py /usr/local/lib/python3.11/site-packages/prowl_browser.py
CMD ["python", "-I", "/app/runner.py"]
