module github.com/Privasys/platform-test-apps/container-app-attestation-token-probe

go 1.24

require enclave-os-mini/clients/go v0.0.0

// The public RA-TLS SDK, cloned at build time (see the Dockerfile).
replace enclave-os-mini/clients/go => ../../../platform/ra-tls-clients/go
