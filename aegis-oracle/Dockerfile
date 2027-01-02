FROM golang:1.26-alpine@sha256:4d2cf55d41880773be5cf6ad35fbdd53d3555d44e476a7892594482eac973bbe AS builder

RUN apk add --no-cache git ca-certificates

# Install vulnx CLI for enrichment tool exec fallback. Built in a throwaway
# module so its dependencies can be raised to patched releases. Versions are
# pinned: vulnx@latest moved to needing a newer Go and broke the build once.
RUN mkdir /tmp/vulnx-build && cd /tmp/vulnx-build \
    && go mod init vulnx-build \
    && go get github.com/projectdiscovery/vulnx/v2/cmd/vulnx@v2.1.0 golang.org/x/net@v0.64.0 \
    && go install github.com/projectdiscovery/vulnx/v2/cmd/vulnx \
    && cd / && rm -rf /tmp/vulnx-build

WORKDIR /build
COPY go.mod go.sum ./
# Download all modules declared in go.mod (verified against go.sum).
# We do NOT run go mod tidy here — tidy strips entries for packages it
# can't see yet (source hasn't been copied), which breaks the build.
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -ldflags="-s -w" -o aegis-oracle ./cmd/aegis-oracle && \
    go build -ldflags="-s -w" -o aegis-oracle-cli ./cmd/aegis-oracle-cli

# ── Runtime image ──────────────────────────────────────────────────────
FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e

# apk upgrade picks up Alpine security fixes published since the base tag.
RUN apk upgrade --no-cache && \
    apk add --no-cache ca-certificates tzdata && \
    addgroup -S oracle && adduser -S oracle -G oracle

WORKDIR /app

COPY --from=builder /build/aegis-oracle          ./aegis-oracle
COPY --from=builder /build/aegis-oracle-cli      ./aegis-oracle-cli
COPY --from=builder /go/bin/vulnx              ./vulnx
COPY knowledgebase/                              ./knowledgebase/
COPY cmd/aegis-oracle/config.yaml               ./config.yaml

# Put vulnx on PATH so the react tool can exec it
ENV PATH="/app:${PATH}"

USER oracle

EXPOSE 8742

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD wget -qO- http://localhost:8742/health || exit 1

ENTRYPOINT ["./aegis-oracle"]
CMD ["-config", "config.yaml"]
