# A static binary on a pinned Alpine base: the same two digest-pinned images
# as our other Go apps (the Alpine/Go sweep rule). Single-arch linux/amd64, no
# provenance/SBOM attestations, so the image manifest digest the enclave pins
# stays stable across rebuilds.
FROM golang:1.27.5-alpine@sha256:116c17d8c68fa18fe4d06e6701246279c4640780f2b45d91282fa33b3bc8e3b1 AS build
WORKDIR /src
COPY main.go .
RUN go mod init holders >/dev/null 2>&1 || true
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /holders main.go

FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
COPY --from=build /holders /holders
# No EXPOSE: the app binds the platform-injected $PORT under host networking.
ENTRYPOINT ["/holders"]
