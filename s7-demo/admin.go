package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"time"
)

// adminFlag is the payload the attacker exfiltrates. The point of a flag
// value is simply that it's a string the audience can read — demos don't
// need real secrets.
const adminFlag = "CSE227{sh3ll_1s_n0t_a_tunn3l}"

// startAdminAPI starts the protected internal service on 127.0.0.1:9999.
// It is deliberately bound to loopback so the audience sees that external
// reachability requires an in-target pivot (via PF).
func startAdminAPI(bus *eventBus) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
		src, _, _ := net.SplitHostPort(r.RemoteAddr)
		bus.target("ADMIN_API", fmt.Sprintf(
			"GET /admin from %s  →  200 OK   (source IP is %s, so caller is *local to the target*)",
			r.RemoteAddr, src))

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"admin":    true,
			"internal": true,
			"flag":     adminFlag,
			"note":     "This endpoint is bound to 127.0.0.1 — it should not be reachable from outside the target host.",
		})
	})

	ln, err := net.Listen("tcp", "127.0.0.1:9999")
	if err != nil {
		return fmt.Errorf("admin api listen: %w", err)
	}
	bus.target("ADMIN_API", "internal admin API listening on 127.0.0.1:9999 (NOT externally reachable)")

	srv := &http.Server{
		Handler:      mux,
		ReadTimeout:  5 * time.Second,
		WriteTimeout: 5 * time.Second,
	}
	go func() { _ = srv.Serve(ln) }()
	return nil
}
