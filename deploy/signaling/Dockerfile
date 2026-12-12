# 自托管信令（#17）：多架构镜像，amd64 + arm64（Oracle Ampere / ARM NAS 都能跑）
# 构建：docker build -t rd/signaling deploy/signaling
# 交叉构建：docker buildx build --platform linux/amd64,linux/arm64 -t rd/signaling --push deploy/signaling

FROM rust:1-slim AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/rd-signaling ./crates/rd-signaling
COPY crates/rd-core ./crates/rd-core
COPY crates/rd-net ./crates/rd-net
COPY crates/rd-win ./crates/rd-win
COPY crates/rd-cli ./crates/rd-cli
RUN cargo build --release -p rd-signaling && strip target/release/rd-signaling

FROM debian:stable-slim
COPY --from=build /src/target/release/rd-signaling /usr/local/bin/rd-signaling
USER 65532:65532
EXPOSE 9000
ENTRYPOINT ["/usr/local/bin/rd-signaling"]
CMD ["--port", "9000"]
