# syntax=docker/dockerfile:1

FROM rust:1-alpine AS builder
RUN apk add --no-cache musl-dev
WORKDIR /app

COPY Cargo.toml Cargo.lock* ./
COPY src ./src
COPY assets ./assets

RUN rustup target add x86_64-unknown-linux-musl || true
RUN cargo build --release --target "$(uname -m)-unknown-linux-musl" \
    && cp "target/$(uname -m)-unknown-linux-musl/release/agent-trap" /agent-trap

FROM scratch
COPY --from=builder /agent-trap /agent-trap
COPY config.example.toml /config.toml
EXPOSE 8080
ENTRYPOINT ["/agent-trap"]
CMD ["--config", "/config.toml"]
