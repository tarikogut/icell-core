# syntax=docker/dockerfile:1
FROM rust:1.95.0-bookworm AS builder
WORKDIR /source
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --locked --release -p icell-lab-demo

FROM debian:bookworm-slim
COPY --from=builder /source/target/release/icell-lab-demo /usr/local/bin/icell-lab-demo
USER 65534:65534
ENTRYPOINT ["/usr/local/bin/icell-lab-demo"]
