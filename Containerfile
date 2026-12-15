# syntax=docker/dockerfile:1
# One image, four static musl binaries (unifi-mcp, unifi-poller, unifi-dashboard,
# unifi-ops). One image because the services share one client and one release
# version, it keeps pulls and signatures to one artifact, and each service is
# selected by the command. No shell, no package manager and no curl in the final
# image; the health check is the binary itself. Build with Docker or Podman:
#   docker buildx build --platform linux/amd64,linux/arm64 -t unifi:dev -f Containerfile .
FROM rust:1-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends musl-tools && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
# Build natively for the platform being built (buildx emulates the other one):
# x86_64 or aarch64 musl, statically linked.
RUN set -eux; \
    T="$(uname -m)-unknown-linux-musl"; \
    rustup target add "$T"; \
    CC_x86_64_unknown_linux_musl=musl-gcc CC_aarch64_unknown_linux_musl=musl-gcc \
    cargo build --release --locked --target "$T" \
      -p unifi-mcp -p unifi-poller -p unifi-dashboard -p unifi-ops; \
    mkdir /out; \
    for b in unifi-mcp unifi-poller unifi-dashboard unifi-ops; do cp "target/$T/release/$b" /out/; done

FROM gcr.io/distroless/static-debian12:nonroot
LABEL org.opencontainers.image.title="UniFi" \
      org.opencontainers.image.description="UniFi MCP server, poller, dashboard and operator CLI" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.source="https://github.com/nyuchi/unifi-tools"
COPY --from=build /out/ /usr/local/bin/
USER 65532:65532
WORKDIR /data
ENV DATA_DIR=/data
EXPOSE 4311
ENTRYPOINT ["/usr/local/bin/unifi-mcp"]
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/unifi-ops", "healthcheck", "http://127.0.0.1:4311/healthz"]
