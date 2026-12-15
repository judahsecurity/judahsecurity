# Prowl reverse-engineering MCP sidecar (n7, P52; built and run live in b1):
# jadx behind a stdio MCP server, for the task-scoped MCP container profiles
# (P22, "rea" template).
#
# Build it yourself and pin the result. The defaults below are the release
# verified in b1 (jadx 1.5.7, sha256 of jadx-1.5.7.zip from
# https://github.com/skylot/jadx/releases/tag/v1.5.7):
#
#   docker build -t prowl-mcp-rea:1 deploy/mcp-rea
#
# To move to another jadx release, pass both build args together:
#
#   --build-arg JADX_VERSION=<x.y.z> --build-arg JADX_SHA256=<sha256 of jadx-x.y.z.zip>
#
# Behind a TLS-intercepting build proxy, hand its CA to the build as a
# BuildKit secret (used only during the RUN step, never stored in the image)
# and pass the proxy as the usual build args:
#
#   docker build --network host --secret id=build_ca,src=/path/to/proxy-ca.crt \
#     --build-arg HTTPS_PROXY=http://127.0.0.1:3128 -t prowl-mcp-rea:1 deploy/mcp-rea
#
# Then register it as a profile (Settings > Sandbox > MCP profiles, or
# POST /admin/sandbox/mcp-profiles from the "rea" template) and turn on
# AGENT_MCP_CONTAINERS with the docker or kubernetes sandbox backend. The
# container runs with no network, a read-only root, every capability dropped,
# uid 65534 and a 64 MiB /tmp; it only sees bytes the backend uploads.
ARG JRE_IMAGE=eclipse-temurin:21-jre
FROM ${JRE_IMAGE}
ARG JADX_VERSION=1.5.7
ARG JADX_SHA256=1755e4242ade71a077438723689f404079592ec7764a3a0572f98fef94ebcbf3
RUN --mount=type=secret,id=build_ca,required=false set -eu; \
    test -n "$JADX_SHA256" || { echo "JADX_SHA256 is required (pin the release archive)"; exit 1; }; \
    cabundle=/etc/ssl/certs/ca-certificates.crt; \
    if [ -s /run/secrets/build_ca ]; then \
      cat /etc/ssl/certs/ca-certificates.crt /run/secrets/build_ca > /tmp/build-ca.pem; cabundle=/tmp/build-ca.pem; \
    fi; \
    for f in /etc/apt/sources.list.d/*.sources /etc/apt/sources.list; do \
      if [ -f "$f" ]; then sed -i 's#http://\([a-z.]*ubuntu.com\)#https://\1#g' "$f"; fi; \
    done; \
    apt-get -o Acquire::https::CAInfo="$cabundle" update; \
    apt-get -o Acquire::https::CAInfo="$cabundle" install -y --no-install-recommends python3 unzip; \
    curl --cacert "$cabundle" -fsSL -o /tmp/jadx.zip \
      "https://github.com/skylot/jadx/releases/download/v${JADX_VERSION}/jadx-${JADX_VERSION}.zip"; \
    echo "${JADX_SHA256}  /tmp/jadx.zip" | sha256sum -c -; \
    mkdir -p /opt/jadx; unzip -q /tmp/jadx.zip -d /opt/jadx; rm -f /tmp/jadx.zip /tmp/build-ca.pem; \
    chmod -R a+rX /opt/jadx; \
    apt-get purge -y unzip; apt-get autoremove -y; rm -rf /var/lib/apt/lists/*
COPY server.py /opt/prowl-rea/server.py
# jadx resolves its config/cache dirs from the JVM's user.home (the passwd
# entry, /nonexistent for uid 65534), not $HOME: on a read-only root that
# fails before any class loads (found in the b1 live run). Point both at /tmp.
ENV JADX_BIN=/opt/jadx/bin/jadx \
    JAVA_OPTS="-Xmx1g -XX:+UseSerialGC -Duser.home=/tmp" \
    JADX_CONFIG_DIR=/tmp/.jadx/config \
    JADX_CACHE_DIR=/tmp/.jadx/cache \
    REA_WORK=/tmp/rea \
    HOME=/tmp
USER 65534:65534
ENTRYPOINT ["python3", "-I", "/opt/prowl-rea/server.py"]
