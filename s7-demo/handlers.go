package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"hop.computer/hop/authkeys"
	"hop.computer/hop/hopserver"
)

// handleMintGrant is the Principal's action: POST /api/grants with form
// field user. Grant type is fixed to Shell for S7. TTL is fixed too — the
// demo is about PF overreach, not about expiry.
func handleMintGrant(w http.ResponseWriter, r *http.Request, state *demoState, bus *eventBus) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	user := r.FormValue("user")
	if user == "" {
		user = "alice"
	}
	ttl := 5 * time.Minute

	state.mu.Lock()
	if state.minted {
		state.mu.Unlock()
		writeJSON(w, map[string]any{"error": "grant already minted — reset first"})
		return
	}
	pub := newDelegatePubKey()
	intent := buildShellIntent(user, pub, ttl)

	bus.principal("ACTION", fmt.Sprintf("Principal is minting a SHELL grant for user=%q (delegate pub=%s…)", user, shortPub(pub)))
	bus.target("agMap.AddAuthGrant", fmt.Sprintf("received intent: type=Shell user=%q pub=%s… ttl=%s",
		user, shortPub(pub), ttl))

	if err := state.srv.AddAuthGrant(&intent); err != nil {
		bus.targetWarn("agMap.AddAuthGrant", fmt.Sprintf("REJECTED: %v", err))
		state.mu.Unlock()
		writeJSON(w, map[string]any{"error": err.Error()})
		return
	}

	state.minted = true
	state.user = user
	state.pub = pub
	state.cmd = "shell"
	state.ttl = ttl
	state.mintedAt = time.Now()
	state.expiresAt = time.Now().Add(ttl)
	state.intent = intent
	state.mu.Unlock()

	bus.target("agMap.AddAuthGrant", "grant stored. keyStore.AddKey(pub) — delegate key is now authorized.")
	bus.principalLevel("GRANT", fmt.Sprintf("✓ grant #1 minted — user=%q, type=SHELL, ttl=%s, delegate=%s…",
		user, ttl, shortPub(pub)), "ok")
	bus.principal("NOTE",
		"Shell grants authorize interactive command execution. Port forwarding "+
			"would require a separate grant type. (So the UI says. We'll see.)")

	writeJSON(w, map[string]any{
		"ok":        true,
		"user":      user,
		"pub":       shortPub(pub),
		"expiresAt": state.expiresAt.Format(time.RFC3339),
	})
}

// handleStartAttacker spawns the attacker goroutine.
func handleStartAttacker(w http.ResponseWriter, r *http.Request, state *demoState, bus *eventBus) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	state.mu.Lock()
	if !state.minted {
		state.mu.Unlock()
		writeJSON(w, map[string]any{"error": "no grant minted"})
		return
	}
	if state.attackerStarted {
		state.mu.Unlock()
		writeJSON(w, map[string]any{"error": "attacker already running"})
		return
	}
	state.attackerStarted = true
	user := state.user
	pub := state.pub
	state.mu.Unlock()

	go runAttacker(state.srv, bus, user, pub)
	writeJSON(w, map[string]any{"ok": true})
}

// handleReset clears demo state so the UI can re-run without restarting.
func handleReset(w http.ResponseWriter, r *http.Request, state *demoState, bus *eventBus, _ *authkeys.SyncAuthKeySet) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	state.mu.Lock()
	// Drain any residual grant so the server is clean for the next run.
	// AuthorizeKeyAuthGrant both drains agMap and removes from keyStore.
	if state.minted {
		_, _ = state.srv.AuthorizeKeyAuthGrant(state.user, state.pub)
	}
	state.minted = false
	state.attackerStarted = false
	state.user = ""
	state.cmd = ""
	state.ttl = 0
	state.mu.Unlock()

	bus.principal("RESET", "demo state cleared — ready for another run")
	writeJSON(w, map[string]any{"ok": true})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func shortPub(pub [32]byte) string {
	h := hex.EncodeToString(pub[:])
	return h[:12]
}

// Sanity: we actually need the hopserver import so the Go toolchain holds
// the reference in main.go imports and not just transitively.
var _ = hopserver.NoSession
