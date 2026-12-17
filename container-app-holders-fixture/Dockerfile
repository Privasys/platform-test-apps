# A static binary on a distroless base. Single-arch linux/amd64, no
# provenance/SBOM attestations, so the image manifest digest the enclave pins
# stays stable across rebuilds.
FROM golang:1.24-bookworm AS build
WORKDIR /src
COPY main.go .
RUN go mod init holders >/dev/null 2>&1 || true
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /holders main.go

FROM gcr.io/distroless/static-debian12
COPY --from=build /holders /holders
# No EXPOSE: the app binds the platform-injected $PORT under host networking.
ENTRYPOINT ["/holders"]
