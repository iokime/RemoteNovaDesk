# SPDX-License-Identifier: Apache-2.0
FROM rust:1-slim-bookworm AS builder
RUN apt-get update && apt-get install -y --no-install-recommends build-essential pkg-config cmake && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY apps apps
COPY server/signaling server/signaling
RUN cargo build --release --locked --bin rnova-signal

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/rnova-signal /usr/local/bin/rnova-signal
EXPOSE 8080/tcp 3478/udp
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/rnova-signal"]
