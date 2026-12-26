# Optional Ghidra runner for Prowl's analyze_binary_ghidra tool.
# Build context: backend/ (see docker-compose.ghidra.yml). Not part of the main image.
FROM eclipse-temurin:21-jdk-jammy@sha256:22f88be5b263ffcbe2e2d70eeea13478a6010736146194f0bfb7f68d91d5bbf1

# Pin the release you vetted: version, build date and the SHA-256 published on
# https://github.com/NationalSecurityAgency/ghidra/releases (pass with --build-arg
# or GHIDRA_* variables in .env). The build refuses an unpinned download.
ARG GHIDRA_VERSION=11.2.1
ARG GHIDRA_BUILD=20241105
ARG GHIDRA_SHA256=

RUN echo "${GHIDRA_SHA256}" | grep -Eqx '[0-9a-fA-F]{64}' || (echo "GHIDRA_SHA256 must be the 64-hex SHA-256 from the Ghidra release page" >&2; exit 1)
RUN apt-get update && apt-get install -y --no-install-recommends curl unzip python3 \
    && rm -rf /var/lib/apt/lists/* \
    && curl -fsSL -o /tmp/ghidra.zip \
       "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_${GHIDRA_VERSION}_build/ghidra_${GHIDRA_VERSION}_PUBLIC_${GHIDRA_BUILD}.zip" \
    && echo "${GHIDRA_SHA256}  /tmp/ghidra.zip" | sha256sum -c - \
    && unzip -q /tmp/ghidra.zip -d /opt \
    && mv /opt/ghidra_${GHIDRA_VERSION}_PUBLIC /opt/ghidra \
    && rm /tmp/ghidra.zip \
    && useradd --uid 10001 --create-home --home-dir /home/ghidra ghidra \
    && install -d -o 10001 -g 10001 -m 0700 /srv/projects

COPY app/services/agent/ghidra_headless.py /srv/ghidra_headless.py
COPY app/services/agent/ghidra_scripts /srv/ghidra_scripts
COPY ghidra_sidecar/server.py /srv/server.py
# ghidra_headless looks for scripts next to itself.
ENV GHIDRA_HEADLESS=/opt/ghidra/support/analyzeHeadless PYTHONDONTWRITEBYTECODE=1 \
    AGENT_GHIDRA_CACHE_DIR=/srv/projects
USER 10001
WORKDIR /srv
EXPOSE 9090
HEALTHCHECK --interval=30s --timeout=5s CMD curl -fsS http://127.0.0.1:9090/health || exit 1
CMD ["python3", "/srv/server.py"]
