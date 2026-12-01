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
	"sync/atomic"
	"time"

	"hop.computer/hop/authgrants"
	"hop.computer/hop/certs"
)

//go:embed templates/* static/*
var assets embed.FS

// demoState holds the live state of ONE scenario run. Clicking Reset
// destroys the previous run (closing all pipes) and lets a fresh Start
// create a new one.
type demoState struct {
	mu sync.Mutex

	started bool

	// pipes
	delConn, delDelegate   net.Conn
	prinConn, prinTarget   net.Conn

	// approval queue
	pending  map[uint64]*pendingApproval
	nextID   atomic.Uint64

	// correlation between the principal's decision and the target's adder,
	// so the target can emit a V8 warning when the stored grant corresponds
	// to an intent the principal already denied. Keyed by the intent's cmd
	// (or "<shell>" for shell intents).
	deniedByCmd map[string]bool
}

// pendingApproval is one row in the approval queue. The approver callback
// posts the row and blocks on `decision`; the UI resolves it by writing
// nil (approve) or a non-nil error (deny) to the channel.
type pendingApproval struct {
	ID       uint64
	Intent   authgrants.Intent
	decision chan error
}

func newDemoState() *demoState {
	return &demoState{
		pending:     make(map[uint64]*pendingApproval),
		deniedByCmd: make(map[string]bool),
	}
}

func main() {
	log.SetFlags(log.Ltime | log.Lmicroseconds)

	bus := newEventBus()
	state := newDemoState()

	bus.target("BOOT", "S4 harness ready — waiting for scenario start")

	mux := http.NewServeMux()
	tmpl := template.Must(template.ParseFS(assets, "templates/dashboard.html"))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		_ = tmpl.Execute(w, nil)
	})
	mux.Handle("/static/", http.FileServer(http.FS(assets)))
	mux.HandleFunc("/events", bus.sseHandler)

	mux.HandleFunc("/api/scenario/start", func(w http.ResponseWriter, r *http.Request) {
		handleStart(w, r, state, bus)
	})
	mux.HandleFunc("/api/approvals/", func(w http.ResponseWriter, r *http.Request) {
		handleApproval(w, r, state, bus)
	})
	mux.HandleFunc("/api/reset", func(w http.ResponseWriter, r *http.Request) {
		handleReset(w, r, state, bus)
	})

	addr := "127.0.0.1:8080"
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("http listen: %v", err)
	}
	fmt.Printf("\n  Principal UI: http://%s\n\n", ln.Addr().String())
	log.Fatal(http.Serve(ln, mux))
}

// buildIntent constructs an Intent that matches the authgrants test
// harness's defaults, so NewCmdIntent-produced intents from the test and
// our demo-produced ones have the same TargetURL (same SNI/user/port).
// This matters: V8 requires the two intents to share TargetURL so the
// principal takes the `else` branch at principal.go:114.
func buildIntent(cmd string) authgrants.Intent {
	var pub [certs.KeyLen]byte
	_, _ = rand.Read(pub[:])

	i := authgrants.Intent{
		GrantType:      authgrants.Command,
		TargetPort:     7777,
		StartTime:      time.Now(),
		ExpTime:        time.Now().Add(time.Hour),
		TargetSNI:      certs.RawStringName("target"),
		TargetUsername: "user",
		DelegateCert:   buildLeafCert(pub),
		AssociatedData: authgrants.GrantData{
			CommandGrantData: authgrants.CommandGrantData{Cmd: cmd},
		},
	}
	return i
}

// buildLeafCert mirrors the test harness's buildTestCert: minimal leaf
// certificate carrying the delegate pubkey. We don't exercise signature
// verification in the demo.
func buildLeafCert(pub [certs.KeyLen]byte) certs.Certificate {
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
