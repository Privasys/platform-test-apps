# Attestation token probe

A live check of `ratls.PlatformVerification` (ra-tls-clients) from inside a container on the platform. `POST /probe` with an optional `{"target": "<enclave host>"}`:

- fetches the attestation-server bearer through the control plane (`GET /api/v1/attestation/token`, the app-identity headers), using `PRIVASYS_CONTROL_PLANE_URL` as the runtime sets it;
- reports the base and added servers, whether the base got a token, and, with a target, whether that enclave's quote verified with every server.

It reports outcomes only, never the token. Deploy it on test for the check, then delete it.
