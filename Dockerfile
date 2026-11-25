# syntax=docker/dockerfile:1
FROM rust:1.100-alpine AS chef
RUN apk add --no-cache build-base musl-dev pkgconf && cargo install cargo-chef --locked
WORKDIR /app

FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --release --recipe-path recipe.json
COPY . .
RUN cargo build --release --locked

FROM alpine:3.24
RUN apk add --no-cache sqlite \
    && addgroup -S app && adduser -S -G app app \
    && mkdir -p /data/files /data/tmp && chown -R app:app /data
COPY --from=builder /app/target/release/file-uploader /usr/local/bin/file-uploader
USER app
EXPOSE 3000
ENTRYPOINT ["/usr/local/bin/file-uploader"]
