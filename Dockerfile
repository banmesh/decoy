FROM golang:1-alpine AS build
WORKDIR /src
COPY go.mod main.go ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /decoy .

FROM scratch
COPY --from=build /decoy /decoy
USER 65534:65534
ENTRYPOINT ["/decoy"]
