# David: Judah's autonomous pentest agent. One container per engagement.
FROM rust:1.97-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
# Built-in skill packs are compiled into the binary.
COPY skills ./skills
RUN cargo build --release --locked -p david

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /work david \
 && mkdir -p /work/david-runs && chown -R david /work
COPY --from=build /src/target/release/david /usr/local/bin/david
USER david
WORKDIR /work
ENV DAVID_OUT=/work/david-runs
ENTRYPOINT ["david"]
CMD ["serve"]
