// Privasys test fixture: container-app-dependency-provider (app B).
//
// A minimal confidential service that stands in for a dependency such as a
// Confidential AI enclave. It boots ready and exposes a tiny "inference"
// endpoint. Another app (container-app-dependency-consumer) depends on this one
// and will only call it after verifying, over RA-TLS, that this exact enclave
// identity is in its pinned attested-dependency set.
//
// The platform terminates RA-TLS in front of the container and stamps this app's
// identity (measurement + OID 4.1 app-id + OID 4.2 code hash + OID 65230.7.1
// dependency set) into the served certificate. The container itself serves plain
// HTTP on the injected $PORT.
package main

import (
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
)

const appVersion = "1.0.0"

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		log.Fatal("PORT environment variable is required")
	}
	name := os.Getenv("PRIVASYS_CONTAINER_NAME")

	mux := http.NewServeMux()

	// Liveness — the manager's readiness probe hits this.
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"status": "ok"})
	})

	mux.HandleFunc("/version", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"version": appVersion})
	})

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, 200, map[string]any{
			"app":     "container-app-dependency-provider",
			"name":    name,
			"version": appVersion,
			"role":    "attested dependency (provider)",
		})
	})

	// A stand-in "inference" call the consumer invokes once the dependency is
	// verified. Echoes the prompt so the e2e can assert the call succeeded.
	mux.HandleFunc("/infer", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Prompt string `json:"prompt"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		// Echo the attested-caller identity the runtime injected on the ingress
		// mutual-RA-TLS path, so the e2e can assert the callee verified the
		// caller (X-Privasys-Peer-* set only after a successful verification;
		// the app itself can never forge them — the runtime strips inbound ones).
		caller := map[string]string{}
		for _, h := range []string{
			"X-Privasys-Peer-Verified", "X-Privasys-Peer-App-Id",
			"X-Privasys-Peer-Image-Digest", "X-Privasys-Peer-Measurement",
		} {
			if v := r.Header.Get(h); v != "" {
				caller[h] = v
			}
		}
		writeJSON(w, 200, map[string]any{
			"completion": "provider processed: " + strings.TrimSpace(body.Prompt),
			"version":    appVersion,
			"caller":     caller,
		})
	})

	checkRoutes(mux)

	addr := fmt.Sprintf("0.0.0.0:%s", port)
	log.Printf("dependency-provider %s listening on %s", name, addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

// checkRoutes is TEMPORARY, for the checks of a runtime release on a dev host:
// what reaches a container, on each kind of route. Values are shortened, so a
// token that should not arrive is recognised and not repeated.
func checkRoutes(mux *http.ServeMux) {
	seen := func(r *http.Request) map[string]any {
		h := map[string]string{}
		for k, v := range r.Header {
			j := strings.Join(v, " || ")
			if len(j) > 40 {
				j = fmt.Sprintf("%s… (%d characters)", j[:16], len(j))
			}
			h[k] = j
		}
		return map[string]any{"method": r.Method, "uri": r.RequestURI, "host": r.Host, "headers": h}
	}
	echo := func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, seen(r)) }
	for _, p := range []string{"/configure", "/check/headers", "/check/me", "/check/owner", "/check/paid"} {
		mux.HandleFunc(p, echo)
	}
	mux.HandleFunc("/check/stream", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		for i := range 3 {
			fmt.Fprintf(w, "data: %d\n\n", i)
			w.(http.Flusher).Flush()
		}
	})
	// A redirect to this container's own address, which only the runtime can
	// reach without a session. Nothing may land there.
	var landed atomic.Int64
	mux.HandleFunc("/check/redirect", func(w http.ResponseWriter, r *http.Request) {
		addr, _ := r.Context().Value(http.LocalAddrContextKey).(fmt.Stringer)
		w.Header().Set("Location", "http://"+addr.String()+"/check/landing")
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc("/check/landing", func(w http.ResponseWriter, r *http.Request) {
		landed.Add(1)
		serveWS(w, r, seen(r))
	})
	mux.HandleFunc("/check/landed", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, map[string]any{"landed": landed.Load()})
	})
	for _, p := range []string{"/check/ws", "/check/ws-me", "/check/ws-owner"} {
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) { serveWS(w, r, seen(r)) })
	}
}

// serveWS accepts a WebSocket, sends what it saw as one text message, and
// closes when the peer does.
func serveWS(w http.ResponseWriter, r *http.Request, seen map[string]any) {
	key := r.Header.Get("Sec-WebSocket-Key")
	hj, ok := w.(http.Hijacker)
	if key == "" || !ok {
		writeJSON(w, http.StatusUpgradeRequired, map[string]any{"error": "a WebSocket route"})
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	msg, _ := json.Marshal(seen)
	fmt.Fprintf(brw, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
		base64.StdEncoding.EncodeToString(sum[:]))
	brw.Write([]byte{0x81, 126, byte(len(msg) >> 8), byte(len(msg))})
	brw.Write(msg)
	brw.Flush()
	io.Copy(io.Discard, brw)
}
