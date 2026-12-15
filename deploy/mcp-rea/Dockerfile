# Prowl reverse-engineering MCP sidecar (n7, P52): jadx behind a stdio MCP
# server, for the task-scoped MCP container profiles (P22, "rea" template).
#
# Not built by CI here. Build it yourself and pin the result:
#
#   docker build -t prowl-mcp-rea:1 \
#     --build-arg JADX_VERSION=1.5.1 \
#     --build-arg JADX_SHA256=<sha256 of jadx-${JADX_VERSION}.zip from the jadx release page> \
#     deploy/mcp-rea
#
# Then register it as a profile (Settings > Sandbox > MCP profiles, or
# POST /admin/sandbox/mcp-profiles from the "rea" template) and turn on
# AGENT_MCP_CONTAINERS with the docker or kubernetes sandbox backend. The
# container runs with no network, a read-only root, every capability dropped,
# uid 65534 and a 64 MiB /tmp; it only sees bytes the backend uploads.
ARG JRE_IMAGE=eclipse-temurin:21-jre
FROM ${JRE_IMAGE}
ARG JADX_VERSION=1.5.1
ARG JADX_SHA256=
RUN set -eu; \
    test -n "$JADX_SHA256" || { echo "JADX_SHA256 is required (pin the release archive)"; exit 1; }; \
    apt-get update; \
    apt-get install -y --no-install-recommends python3 curl unzip ca-certificates; \
    curl -fsSL -o /tmp/jadx.zip \
      "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip"; \
    echo "${JADX_SHA256}  /tmp/jadx.zip" | sha256sum -c -; \
    mkdir -p /opt/jadx; unzip -q /tmp/jadx.zip -d /opt/jadx; rm -f /tmp/jadx.zip; \
    chmod -R a+rX /opt/jadx; \
    apt-get purge -y curl unzip; apt-get autoremove -y; rm -rf /var/lib/apt/lists/*
COPY server.py /opt/prowl-rea/server.py
ENV JADX_BIN=/opt/jadx/bin/jadx \
    JAVA_OPTS="-Xmx1g -XX:+UseSerialGC" \
    REA_WORK=/tmp/rea \
    HOME=/tmp
USER 65534:65534
ENTRYPOINT ["python3", "-I", "/opt/prowl-rea/server.py"]
