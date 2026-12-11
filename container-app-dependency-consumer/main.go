// Privasys test fixture: container-app-dependency-consumer (app A).
//
// A confidential service that depends on container-app-dependency-provider
// (app B). When asked, it opens an RA-TLS connection to the provider and — before
// sending any application data — enforces, fail-closed, that the provider's
// enclave identity is in this app's pinned attested-dependency set (the same set
// the runtime seals into certificate extension OID 1.3.6.1.4.1.65230.7.1). Only
// then does it call the provider's /infer endpoint.
//
// Two checks run on the peer:
//  1. RA-TLS binding (challenge-bound quote + report-data): the certificate's
//     key and this session are what the quote commits to.
//  2. The dependency pin (depcheck): the peer must match the identity pinned for
//     its app-id. An undeclared enclave is refused.
//
// The quote is confirmed by the platform's attestation servers through
// ratls.PlatformVerification (ra-tls-clients): Privasys's server always, plus
// any the control plane adds; every one must confirm, else the call refuses.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"enclave-os-mini/clients/go/ratls"

	"container-app-dependency-consumer/depcheck"
)

const appVersion = "1.0.0"

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		log.Fatal("PORT environment variable is required")
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"status": "ok"})
	})
	mux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"version": appVersion})
	})
	mux.HandleFunc("/ask", handleAsk)

	addr := fmt.Sprintf("0.0.0.0:%s", port)
	log.Printf("dependency-consumer listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}

// handleAsk connects to the provider, verifies it is a pinned dependency, then
// forwards the prompt to the provider's /infer.
func handleAsk(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Prompt string `json:"prompt"`
		// ProviderURL lets the caller name the provider at call time (host or
		// host:port). Falls back to the PROVIDER_URL env var. This keeps the
		// fixture usable on the container-app deploy path, which does not inject
		// custom env vars.
		ProviderURL string `json:"provider_url"`
	}
	_ = json.NewDecoder(r.Body).Decode(&body)

	host, portNum, err := providerHostPort(body.ProviderURL)
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	// Egress dependency pin (OID 6.1). Optional: when the runtime injects no
	// pinned set (PRIVASYS_ATTESTED_DEPENDENCIES unset, e.g. an ingress-only
	// test), the egress dependency check is skipped so the ingress mutual-RA-TLS
	// leg (the provider verifying THIS caller) can be exercised on its own.
	pinned, err := depcheck.LoadPinnedSet()
	if err != nil {
		writeJSON(w, 500, map[string]any{"error": err.Error()})
		return
	}
	enforceEgress := len(pinned.Entries) > 0

	// Challenge mode (the default): the provider's evidence is requested after
	// the handshake and bound to this connection's exporter value.
	opts := &ratls.Options{ServerName: host}
	// Ingress mutual RA-TLS v2: the manager makes the connection with this
	// container's identity, quoted for it, so a provider that pins
	// allowed-callers can verify us; the container never holds the key (the
	// old flow only on a host before Enclave OS Virtual tdx-v0.2.157). Without
	// the manager URL the dial is server-auth only (then the provider must not
	// require a caller).
	var client *ratls.Client
	if mgrURL := os.Getenv("PRIVASYS_MANAGER_URL"); mgrURL != "" {
		id := ratls.NewEgressIdentity(mgrURL, os.Getenv("PRIVASYS_CONTAINER_TOKEN"))
		client, err = id.ConnectCompat(host, portNum, opts)
	} else {
		client, err = ratls.Connect(host, portNum, opts)
	}
	if err != nil {
		writeJSON(w, 502, map[string]any{"error": "connect provider: " + err.Error()})
		return
	}
	defer client.Close()

	certs := client.PeerCertificates()
	if len(certs) == 0 {
		writeJSON(w, 502, map[string]any{"error": "provider presented no certificate"})
		return
	}
	leaf := certs[0]

	if enforceEgress {
		// (1) The quote, confirmed by the platform's attestation servers (every
		// one must confirm), and RA-TLS v2 binding: the evidence obtained after
		// the handshake must commit to the leaf key and this connection. Fails
		// closed on a refused quote, a missing server, or a relayed or co-located
		// quote that cannot commit to this TLS session.
		qv, err := platformVerification()
		if err != nil {
			writeJSON(w, 502, map[string]any{"error": "attestation servers: " + err.Error()})
			return
		}
		policy := &ratls.VerificationPolicy{TEE: ratls.TeeTypeTDX, QuoteVerification: qv}
		if _, err := client.VerifyCertificate(policy); err != nil {
			writeJSON(w, 502, map[string]any{"error": "provider attestation failed: " + err.Error()})
			return
		}
		// (2) The dependency pin: the provider must be a declared dependency of
		// THIS app and match the pinned identity. Fail closed otherwise.
		if err := depcheck.VerifyPeer(leaf, ratls.TeeTypeTDX, pinned); err != nil {
			writeJSON(w, 403, map[string]any{"error": "provider is not a pinned dependency: " + err.Error()})
			return
		}
	}

	// Forward the prompt to the provider. On the ingress mutual-RA-TLS path the
	// provider's runtime verifies OUR presented client certificate and either
	// echoes our attested identity in X-Privasys-Peer-* (which the provider
	// returns under "caller") or rejects us with 403.
	reqBody, _ := json.Marshal(map[string]string{"prompt": body.Prompt})
	resp, err := client.HTTPDo(http.MethodPost, "/infer", host, reqBody, "")
	if err != nil {
		writeJSON(w, 502, map[string]any{"error": "provider call failed: " + err.Error()})
		return
	}
	defer resp.Body.Close()
	var inferOut map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&inferOut)
	writeJSON(w, resp.StatusCode, map[string]any{
		"provider":        inferOut,
		"provider_status": resp.StatusCode,
		"egress_verified": enforceEgress,
	})
}

// defaultProviderURL is used when neither the /ask body nor the env supplies a
// target. The container-app deploy path injects no custom env and the tool-call
// schema drops unknown body fields, so the paired provider fixture's stable
// hostname is baked in as the fallback for the ingress mutual-RA-TLS e2e.
const defaultProviderURL = "mratls-prov.apps-test.privasys.org"

func providerHostPort(override string) (string, int, error) {
	url := override
	if url == "" {
		url = os.Getenv("PROVIDER_URL")
	}
	if url == "" {
		url = defaultProviderURL
	}
	url = strings.TrimPrefix(strings.TrimPrefix(url, "https://"), "http://")
	host, portStr, found := strings.Cut(url, ":")
	if !found {
		return host, 443, nil
	}
	p, err := strconv.Atoi(strings.TrimRight(portStr, "/"))
	if err != nil {
		return "", 0, fmt.Errorf("invalid PROVIDER_URL port")
	}
	return host, p, nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// The platform quote verification is built once and reused, so its bearer
// cache is shared across calls; a failed setup is retried on the next call.
// It is built under its own deadline, not a request's context, so a caller
// hanging up mid-setup cannot fail it.
const qvSetupTimeout = 30 * time.Second

var (
	qvMu sync.Mutex
	qv   *ratls.QuoteVerification
)

func platformVerification() (ratls.QuoteVerification, error) {
	qvMu.Lock()
	defer qvMu.Unlock()
	if qv != nil {
		return *qv, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), qvSetupTimeout)
	defer cancel()
	v, err := ratls.PlatformVerification(ctx)
	if err != nil {
		return ratls.QuoteVerification{}, err
	}
	qv = &v
	return v, nil
}
