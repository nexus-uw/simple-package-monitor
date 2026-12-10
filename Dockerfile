# Build on the builder's architecture and cross-compile a static binary.
# golang:1.27.5
FROM --platform=$BUILDPLATFORM golang:1.27.5@sha256:6db9523eb7ed8157357b9730693b4f860d7b087b22b3beda68c31f222a90f3c4 AS build

WORKDIR /src
COPY go.mod ./
COPY cmd/spm-server/main.go ./cmd/spm-server/main.go
COPY internal/buildinfo/version.go ./internal/buildinfo/version.go

ARG TARGETOS
ARG TARGETARCH
# Same semver the Makefile stamps into the binaries. Git is not in the
# build context, so CI passes scripts/version.sh. The default is a valid
# semver for a local docker build that does not set the arg.
ARG VERSION=0.0.0-dev
# e_machine is little-endian: amd64 is 3e00, arm64 is b700.
RUN mkdir -p /out/data \
    && chown 65532:65532 /out/data \
    && chmod 0755 /out/data \
    && test -n "$TARGETOS" && test -n "$TARGETARCH" \
    && CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
       go build -trimpath -ldflags="-s -w -X github.com/nexus-uw/simple-package-monitor/internal/buildinfo.Version=${VERSION}" -o /out/spm-server ./cmd/spm-server \
    && machine=$(od -An -t x1 -j 18 -N 2 /out/spm-server | tr -d ' \n') \
    && case "${TARGETARCH}:${machine}" in \
         amd64:3e00|arm64:b700) ;; \
         *) echo "spm-server ELF machine ${machine} does not match ${TARGETARCH}" >&2; exit 1 ;; \
       esac

# gcr.io/distroless/static:nonroot — no shell, non-root uid 65532.
FROM gcr.io/distroless/static:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

COPY --from=build --chown=65532:65532 /out/spm-server /spm-server
COPY --from=build --chown=65532:65532 /out/data /data

USER 65532:65532
WORKDIR /data
VOLUME ["/data"]
ENV SPM_LISTEN_ADDR=:8080
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/spm-server", "healthcheck"]

ENTRYPOINT ["/spm-server"]

LABEL org.opencontainers.image.source="https://github.com/nexus-uw/simple-package-monitor" \
      org.opencontainers.image.title="spm-server" \
      org.opencontainers.image.description="Plain-HTTP server for simple-package-monitor. Terminate TLS at Caddy or nginx." \
      org.opencontainers.image.licenses="MIT"
