// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0.

// Live check of ratls.PlatformVerification (ra-tls-clients): from inside a
// container on the platform, fetch the attestation-server bearer through the
// control plane, then verify a real enclave's quote with it. It reports only
// outcomes: never the token.
package main

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"enclave-os-mini/clients/go/ratls"
)

type report struct {
	ControlPlaneURL     string   `json:"control_plane_url"`
	AttestationServers  string   `json:"attestation_servers_env"`
	SetupError          string   `json:"setup_error,omitempty"`
	Base                []string `json:"base,omitempty"`
	BaseHasToken        []bool   `json:"base_has_token,omitempty"`
	Extra               []string `json:"extra,omitempty"`
	TokenFetched        bool     `json:"token_fetched"`
	Target              string   `json:"target,omitempty"`
	Verified            bool     `json:"verified"`
	VerifyError         string   `json:"verify_error,omitempty"`
	ServerStatuses      []string `json:"server_statuses,omitempty"`
	ElapsedMilliseconds int64    `json:"elapsed_ms"`
}

func probe(ctx context.Context, target string) report {
	start := time.Now()
	r := report{
		ControlPlaneURL:    os.Getenv(ratls.EnvControlPlaneURL),
		AttestationServers: os.Getenv(ratls.EnvAttestationServers),
		Target:             target,
	}
	defer func() { r.ElapsedMilliseconds = time.Since(start).Milliseconds() }()
	qv, err := ratls.PlatformVerification(ctx)
	if err != nil {
		r.SetupError = err.Error()
		return r
	}
	for _, s := range qv.Base {
		r.Base = append(r.Base, s.URL)
		r.BaseHasToken = append(r.BaseHasToken, s.Token != nil)
		if s.Token != nil {
			if t, err := s.Token.Token(ctx); err == nil && t != "" {
				r.TokenFetched = true
			}
		}
	}
	for _, s := range qv.Extra {
		r.Extra = append(r.Extra, s.URL)
	}
	if target == "" {
		return r
	}
	c, err := ratls.Connect(target, 443, &ratls.Options{Timeout: 20 * time.Second})
	if err != nil {
		r.VerifyError = "connect: " + err.Error()
		return r
	}
	defer c.Close()
	info, err := c.VerifyCertificate(&ratls.VerificationPolicy{TEE: ratls.TeeTypeTDX, QuoteVerification: qv})
	if err != nil {
		r.VerifyError = err.Error()
		return r
	}
	r.Verified = true
	for _, v := range info.QuoteVerifications {
		r.ServerStatuses = append(r.ServerStatuses, v.URL+": "+string(v.Result.Status))
	}
	return r
}

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}
	mux := http.NewServeMux()
	handle := func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Target string `json:"target"`
		}
		if r.Method == http.MethodPost {
			b, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
			_ = json.Unmarshal(b, &in)
		} else {
			in.Target = r.URL.Query().Get("target")
		}
		ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
		defer cancel()
		out := probe(ctx, strings.TrimSpace(in.Target))
		log.Printf("probe: control plane set=%t base=%v extra=%v token=%t verified=%t setup_error=%q verify_error=%q",
			out.ControlPlaneURL != "", out.Base, out.Extra, out.TokenFetched, out.Verified, out.SetupError, out.VerifyError)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	}
	mux.HandleFunc("GET /probe", handle)
	mux.HandleFunc("POST /probe", handle)
	ok := func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") }
	mux.HandleFunc("GET /health", ok)
	mux.HandleFunc("GET /healthz", ok)
	log.Printf("listening on :%s", port)
	log.Fatal(http.ListenAndServe(":"+port, mux))
}
