# syntax=docker/dockerfile:1
FROM rust:1-bookworm AS build
WORKDIR /agent
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src && echo 'fn main(){}' >src/main.rs && cargo build --locked --release -j3
COPY src ./src
RUN touch src/main.rs && cargo build --locked --release -j3 && mkdir /state && chown 65532:65532 /state

FROM gcr.io/distroless/cc-debian12:nonroot AS runtime
FROM scratch
# Omit libstdc++'s GDB Python helpers even from the underlying image layers.
COPY --from=runtime --exclude=**/*.py --exclude=**/*.pyc / /
WORKDIR /home/nonroot
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
ARG VCS_REF=unversioned
LABEL org.opencontainers.image.title="OpsLink Agent" org.opencontainers.image.version="3.0.6" org.opencontainers.image.source="https://github.com/utoptop/opslink" org.opencontainers.image.revision="${VCS_REF}"
COPY --from=build /agent/target/release/opslink-agent /opslink-agent
COPY --from=build --chown=65532:65532 /state /var/lib/opslink-agent
USER 65532:65532
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s --retries=3 CMD ["/opslink-agent","--healthcheck"]
ENTRYPOINT ["/opslink-agent"]
