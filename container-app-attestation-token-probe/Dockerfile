# The live check of ra-tls-clients PlatformVerification. Single-arch
# linux/amd64, no provenance/SBOM, so the image digest stays stable.
FROM golang:1.24-bookworm AS build
# The public RA-TLS SDK, pinned by commit (a tag can move).
ARG RA_TLS_CLIENTS_REF=d9c0c7f59f11080b69c30931ad11cdc84aa2abf7
RUN git clone https://github.com/Privasys/ra-tls-clients /ra-tls-clients \
    && git -C /ra-tls-clients checkout "${RA_TLS_CLIENTS_REF}"
WORKDIR /src
COPY . /src
RUN go mod edit -replace enclave-os-mini/clients/go=/ra-tls-clients/go \
    && GOFLAGS=-mod=mod CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /probe .

FROM gcr.io/distroless/static-debian12
COPY --from=build /probe /probe
# No EXPOSE: the app binds the platform-injected $PORT.
ENTRYPOINT ["/probe"]
