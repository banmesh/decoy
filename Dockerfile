# syntax=docker/dockerfile:1

# --- build stage ---
FROM golang:1.27.5-alpine AS build
WORKDIR /src
COPY go.mod go.sum* ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=linux \
    go build -tags=no_fs_access -trimpath -ldflags="-s -w" -o /out/decoy ./cmd/decoy

# --- runtime stage ---
FROM alpine:3.25.1 AS decoy

ARG BUILD_DATE
ARG VCS_REF
ARG VERSION

LABEL org.opencontainers.image.title="BanMesh Decoy" \
      org.opencontainers.image.description="Golang HTTP honeypot responder with build in Coraza WAF" \
      org.opencontainers.image.vendor="itxworks | banmesh" \
      org.opencontainers.image.authors="Michael Pap" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.revision="${VCS_REF}" \
      org.opencontainers.image.version="${VERSION}"

RUN apk upgrade --no-cache \
    && apk add --no-cache ca-certificates \
    && adduser -D -u 65532 -g 65532 nonroot \
    && mkdir -p /var/log/decoy \
    && chown 65532:65532 /var/log/decoy \
    && chmod 750 /var/log/decoy

COPY --from=build /out/decoy /decoy

WORKDIR /
USER nonroot:nonroot

EXPOSE 8080
HEALTHCHECK CMD wget -qO- http://127.0.0.1:8081/healthz || exit 1
ENTRYPOINT ["/decoy"]