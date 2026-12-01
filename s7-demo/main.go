package main

import (
	"crypto/rand"
	"embed"
	"fmt"
	"html/template"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"hop.computer/hop/authgrants"
	"hop.computer/hop/authkeys"
	"hop.computer/hop/certs"
	"hop.computer/hop/config"
	"hop.computer/hop/hopserver"
	"hop.computer/hop/keys"
)

//go:embed templates/* static/*
var assets embed.FS

// demoState is the single piece of session state the demo UI tracks.
// Exactly one grant at a time — this keeps the visual narrative clean.
type demoState struct {
	mu sync.Mutex

	srv *hopserver.HopServer

	minted      bool
	user        string
	pub         keys.DHPublicKey
	cmd         string // "shell" for S7; included so the UI reads "shell"
	ttl         time.Duration
	mintedAt    time.Time
	expiresAt   time.Time
	intent      authgrants.Intent

	attackerStarted bool
}

func main() {
	log.SetFlags(log.Ltime | log.Lmicroseconds)

	bus := newEventBus()

	// Protected asset: a localhost-only "admin API" the attacker exfiltrates.
	if err := startAdminAPI(bus); err != nil {
		log.Fatalf("admin api: %v", err)
	}

	// Real HopServer, in-memory (no transport). This is the exact server the
	// S7 scenario test exercises.
	ks := authkeys.NewSyncAuthKeySet()
	srv, err := hopserver.NewHopServerExt(nil, &config.ServerConfig{
		EnableAuthgrants: true,
	}, ks)
	if err != nil {
		log.Fatalf("hopserver: %v", err)
	}
	bus.target("BOOT", "hopserver initialized (authgrants enabled, no transport)")

	state := &demoState{srv: srv}

	// Routes.
	mux := http.NewServeMux()

	tmpl := template.Must(template.ParseFS(assets, "templates/dashboard.html"))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		_ = tmpl.Execute(w, nil)
	})

	// Static assets.
	mux.Handle("/static/", http.FileServer(http.FS(assets)))

	// SSE feed.
	mux.HandleFunc("/events", bus.sseHandler)

	// Mint endpoint — the Principal's single action in this demo.
	mux.HandleFunc("/api/grants", func(w http.ResponseWriter, r *http.Request) {
		handleMintGrant(w, r, state, bus)
	})

	// Attacker trigger.
	mux.HandleFunc("/api/attacker/start", func(w http.ResponseWriter, r *http.Request) {
		handleStartAttacker(w, r, state, bus)
	})

	// Reset for re-running without restarting.
	mux.HandleFunc("/api/reset", func(w http.ResponseWriter, r *http.Request) {
		handleReset(w, r, state, bus, ks)
	})

	addr := "127.0.0.1:8080"
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("http listen: %v", err)
	}
	fmt.Printf("\n  Principal UI: http://%s\n", ln.Addr().String())
	fmt.Printf("  Admin API:    http://127.0.0.1:9999/admin\n\n")
	log.Fatal(http.Serve(ln, mux))
}

// newDelegatePubKey generates a random X25519 pubkey for the delegate.
// We don't use real cert chains in this demo — the vulnerability is about
// grant-type gating, not cert validation.
func newDelegatePubKey() keys.DHPublicKey {
	var pub keys.DHPublicKey
	_, _ = rand.Read(pub[:])
	return pub
}

// buildShellIntent constructs a Shell grant intent for (user, pub) with the
// given TTL, matching the S7 test's addShellGrant exactly.
func buildShellIntent(user string, pub keys.DHPublicKey, ttl time.Duration) authgrants.Intent {
	now := time.Now()
	return authgrants.Intent{
		GrantType:      authgrants.Shell,
		TargetPort:     7777,
		StartTime:      now,
		ExpTime:        now.Add(ttl),
		TargetSNI:      certs.RawStringName("target"),
		TargetUsername: user,
		DelegateCert:   buildLeafCert(pub),
		AssociatedData: authgrants.GrantData{ShellGrantData: authgrants.ShellGrantData{}},
	}
}

// buildLeafCert mirrors hopserver's test harness l2TestCert: minimal leaf
// cert carrying the delegate pubkey. Signature is random — this demo does
// not exercise cert verification, only grant-type dispatch.
func buildLeafCert(pub keys.DHPublicKey) certs.Certificate {
	var sig [certs.SignatureLen]byte
	_, _ = rand.Read(sig[:])
	return certs.Certificate{
		Version:   1,
		Type:      certs.Leaf,
		IssuedAt:  time.Unix(0x0102030405060708, 0),
		ExpiresAt: time.Unix(0x0FEDCBA098765432, 0),
		IDChunk: certs.IDChunk{
			Blocks: []certs.Name{{
				Type:  certs.TypeDNSName,
				Label: []byte("demo.delegate"),
			}},
		},
		PublicKey: pub,
		Parent: certs.SHA3Fingerprint{
			1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
			11, 12, 13, 14, 15, 16, 17, 18, 19, 20,
			21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
		},
		Signature: sig,
	}
}
