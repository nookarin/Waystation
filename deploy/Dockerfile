# syntax=docker/dockerfile:1
#
# Build from the repository root:
#   docker build -f deploy/Dockerfile -t ghcr.io/nookarin/waystation:dev .

# The Departures Board (React) is built first and embedded into the binary.
FROM --platform=$BUILDPLATFORM node:22-alpine AS web
WORKDIR /web
COPY web/app/package.json web/app/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
COPY web/app/ ./
RUN npm run build   # writes to ../dist, i.e. /dist

FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS=linux
ARG TARGETARCH
ARG VERSION=dev
WORKDIR /src

COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download

COPY . .
COPY --from=web /dist ./web/dist
# Pure Go (no CGO): the binary runs on a bare distroless/static base.
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" \
    -o /out/waystationd ./cmd/waystationd \
 && mkdir -p /out/data

FROM gcr.io/distroless/static:nonroot
LABEL org.opencontainers.image.title="Waystation" \
      org.opencontainers.image.description="Self-hosted private mesh network and personal cloud storage" \
      org.opencontainers.image.source="https://github.com/nookarin/waystation" \
      org.opencontainers.image.licenses="AGPL-3.0-only"

COPY --from=build /out/waystationd /usr/local/bin/waystationd
# /data is owned by the unprivileged user (uid 65532) so a named volume works
# out of the box. For a bind mount, chown the host folder to 65532 (see README).
COPY --from=build --chown=65532:65532 /out/data /data

USER 65532:65532
ENV WAYSTATION_DATA=/data
VOLUME ["/data"]

# Pure-Go health probe (distroless has no shell or curl).
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/waystationd", "--healthcheck"]

ENTRYPOINT ["/usr/local/bin/waystationd"]
