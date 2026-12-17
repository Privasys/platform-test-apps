// container-app-holders-fixture is the smallest app with holder folders: it
// declares one app_storage resource and serves only its health probe. It lives
// on the dev host permanently so every runtime roll loads an app whose volume
// root the runtime keeps immutable (the path that broke in tdx-v0.2.183).
package main

import (
	"log"
	"net/http"
	"os"
)

func main() {
	port := os.Getenv("PORT")
	if port == "" {
		log.Fatal("PORT environment variable is required")
	}
	mux := http.NewServeMux()
	// Liveness: the manager's readiness probe hits this.
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok\n"))
	})
	log.Fatal(http.ListenAndServe(":"+port, mux))
}
