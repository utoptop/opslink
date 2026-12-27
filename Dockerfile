# syntax=docker/dockerfile:1

# ==============================================================================
# Stage 1: Build React + TypeScript + Vite + Tailwind CSS frontend bundle
# ==============================================================================
# Normalize only application versions in dependency layers. Actual manifests
# are copied back before compiling either artifact.
FROM --platform=$BUILDPLATFORM node:22-alpine AS manifests
WORKDIR /meta
COPY Cargo.toml Cargo.lock web/package.json web/package-lock.json ./
RUN sed -i '/^\[package\]/,/^\[dependencies\]/s/^version = .*/version = "0.0.0"/' Cargo.toml && \
    sed -i '/^name = "aegis-ssh"$/ {n;s/^version = .*/version = "0.0.0"/;}' Cargo.lock && \
    node -e "for (const f of ['package.json','package-lock.json']) {const p=require('./'+f);p.version='0.0.0';if(p.packages)p.packages[''].version=p.version;require('fs').writeFileSync(f,JSON.stringify(p))}"

FROM --platform=$BUILDPLATFORM node:22-alpine AS frontend-builder
WORKDIR /app/web

COPY --from=manifests /meta/package.json /meta/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --prefer-offline --no-audit --no-fund

COPY web/ ./
RUN npm run build

# ==============================================================================
# Stage 2: Build single-binary Rust Edition 2024 backend with embedded web/dist
# ==============================================================================
# Native musl builds for both Linux architectures. The runtime has no dynamic loader.
FROM rust:1-alpine@sha256:1906bb6dd3d6de828a5b0707f06fb35c1f1de4e79c3bceb0193df54e7caa6d32 AS dependency-builder
RUN apk add --no-cache build-base pkgconf
WORKDIR /app

ARG CARGO_BUILD_JOBS=3
ENV CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS} CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4

# Pre-compile third-party dependencies for optimal layer caching
COPY --from=manifests /meta/Cargo.toml /meta/Cargo.lock ./
RUN mkdir -p src web/dist \
    && echo "fn main() {}" > src/main.rs \
    && echo "" > src/lib.rs \
    && cargo build --release --locked \
    && rm -rf src target/release/aegis-ssh target/release/deps/aegis_ssh* target/release/deps/libaegis_ssh* target/release/.fingerprint/aegis-ssh-*

FROM dependency-builder AS backend-builder
ARG VCS_REF=unversioned
ENV OPSLINK_REVISION=${VCS_REF}
# Copy real Rust sources and built frontend assets for rust-embed
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY agent/docker-compose.yml agent/docker-run.txt ./agent/
COPY docs/3.0.2/workspaces.openapi.json ./docs/3.0.2/
COPY --from=frontend-builder /app/web/dist ./web/dist

RUN touch src/lib.rs src/main.rs \
    && cargo build --release --locked \
    && test "$(stat -c%s target/release/aegis-ssh)" -gt 3000000 \
    && readelf -l -d target/release/aegis-ssh > /tmp/elf-headers \
    && ! grep -Eq 'INTERP|NEEDED' /tmp/elf-headers \
    && mkdir -p /data \
    && chown 65532:65532 /data

# ==============================================================================
# Stage 3: Minimal distroless nonroot runtime image
# ==============================================================================
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
WORKDIR /home/nonroot
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
ARG VCS_REF=unversioned
ARG SOURCE_URL
ARG VERSION=3.6.0
LABEL org.opencontainers.image.title="OpsLink" org.opencontainers.image.version="${VERSION}" org.opencontainers.image.source="${SOURCE_URL}" org.opencontainers.image.revision="${VCS_REF}"
ENV MALLOC_ARENA_MAX=2 MALLOC_TRIM_THRESHOLD_=131072 TOKIO_WORKER_THREADS=3

COPY --from=backend-builder /app/target/release/aegis-ssh /usr/local/bin/aegis-ssh
COPY --from=backend-builder --chown=65532:65532 /data /data

VOLUME ["/data"]
EXPOSE 8080
USER 65532:65532

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/aegis-ssh", "--healthcheck"]

ENTRYPOINT ["/usr/local/bin/aegis-ssh"]
CMD ["--config", "/etc/opslink/opslink.toml"]
