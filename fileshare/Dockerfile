FROM rust:1-bookworm AS build
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY src src
COPY tests tests
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN useradd --system app && mkdir /data /keys && chown app /data /keys
COPY --from=build /app/target/release/fileshare /usr/local/bin/fileshare
USER app
ENV DATA_DIR=/data KEY_FILE=/keys/kem.seed BIND=0.0.0.0:8080
VOLUME ["/data", "/keys"]
EXPOSE 8080
ENTRYPOINT ["fileshare"]
