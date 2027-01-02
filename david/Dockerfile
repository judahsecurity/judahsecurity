# David: Judah's autonomous pentest agent. One container per engagement.
FROM rust:1.97-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release --locked -p david

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates git \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /work david \
 && mkdir -p /work/david-runs && chown -R david /work
COPY --from=build /src/target/release/david /usr/local/bin/david
COPY profiles /etc/david
USER david
WORKDIR /work
ENV DAVID_OUT=/work/david-runs
ENTRYPOINT ["david"]
CMD ["serve"]
