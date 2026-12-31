# syntax=docker/dockerfile:1
FROM rust:1.95.0-bookworm AS source
WORKDIR /source
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY config ./config

FROM source AS tests
RUN cargo test --workspace --locked --jobs 1

FROM source AS builder
RUN cargo build --locked --release -p icell-integration-demo --jobs 1

FROM debian:bookworm-slim
COPY --from=builder /source/target/release/icell-integration-demo /usr/local/bin/icell-integration-demo
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/icell-integration-demo"]
