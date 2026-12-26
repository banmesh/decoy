# syntax=docker/dockerfile:1

# Build: latest Go 1.x on Alpine, so standard library fixes arrive with each rebuild.
FROM golang:1-alpine AS build
RUN apk update && apk upgrade --no-cache
WORKDIR /src
COPY go.mod *.go ./
RUN go vet ./... && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /decoy .

# Runtime: patched Alpine with the binary only.
FROM alpine:3.25
RUN apk update && apk upgrade --no-cache && apk add --no-cache ca-certificates
COPY --from=build /decoy /decoy
USER 65534:65534
ENTRYPOINT ["/decoy"]