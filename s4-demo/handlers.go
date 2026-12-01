package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
)

// handleStart creates a fresh scenario run: two pipes, start the
// principal + target instances, kick off the delegate.
func handleStart(w http.ResponseWriter, r *http.Request, state *demoState, bus *eventBus) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	state.mu.Lock()
	if state.started {
		state.mu.Unlock()
		writeJSON(w, map[string]any{"error": "scenario already running — reset first"})
		return
	}
	state.started = true

	delConn, delDelegate := net.Pipe()
	prinConn, prinTarget := net.Pipe()
	state.delConn = delConn
	state.delDelegate = delDelegate
	state.prinConn = prinConn
	state.prinTarget = prinTarget
	state.mu.Unlock()

	bus.principal("SCENARIO", "scenario started — principal is online and watching for intent requests.")
	bus.target("SCENARIO", "target online — accepting intent comms from the principal.")

	startTarget(state, bus, prinTarget)
	startPrincipal(state, bus, delConn, prinConn)

	go runDelegate(bus, delDelegate)

	writeJSON(w, map[string]any{"ok": true})
}

// handleApproval resolves a pending approval. The URL is
//
//	POST /api/approvals/{id}/approve
//	POST /api/approvals/{id}/deny
//
// The approver blocked on pend.decision; we send nil (approve) or an
// error (deny) to unblock it.
func handleApproval(w http.ResponseWriter, r *http.Request, state *demoState, bus *eventBus) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	// /api/approvals/{id}/{action}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/approvals/"), "/")
	if len(parts) != 2 {
		http.Error(w, "bad path", http.StatusBadRequest)
		return
	}
	id, err := strconv.ParseUint(parts[0], 10, 64)
	if err != nil {
		http.Error(w, "bad id", http.StatusBadRequest)
		return
	}
	action := parts[1]

	state.mu.Lock()
	pend, ok := state.pending[id]
	state.mu.Unlock()
	if !ok {
		writeJSON(w, map[string]any{"error": "no pending approval with that id"})
		return
	}

	switch action {
	case "approve":
		pend.decision <- nil
	case "deny":
		pend.decision <- fmt.Errorf("user denied intent #%d", id)
	default:
		http.Error(w, "bad action", http.StatusBadRequest)
		return
	}
	// Tell the UI to remove the pending card.
	bus.publish(event{
		Stream:  "principal",
		Tag:     "RESOLVED",
		Message: fmt.Sprintf(`{"id":%d,"action":%q}`, id, action),
		Level:   "resolved",
	})
	writeJSON(w, map[string]any{"ok": true})
}

// handleReset tears down the current run.
func handleReset(w http.ResponseWriter, r *http.Request, state *demoState, bus *eventBus) {
	if r.Method != http.MethodPost {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	state.mu.Lock()
	// Close pipes to unblock any goroutines stuck on reads/writes.
	for _, c := range []net.Conn{state.delConn, state.delDelegate, state.prinConn, state.prinTarget} {
		if c != nil {
			_ = c.Close()
		}
	}
	state.delConn = nil
	state.delDelegate = nil
	state.prinConn = nil
	state.prinTarget = nil

	// Drain any pending approvals so the approver goroutines exit cleanly.
	for id, p := range state.pending {
		select {
		case p.decision <- fmt.Errorf("scenario reset"):
		default:
		}
		delete(state.pending, id)
	}
	state.deniedByCmd = make(map[string]bool)
	state.started = false
	state.mu.Unlock()

	bus.principal("RESET", "scenario torn down — click Start to run again")
	writeJSON(w, map[string]any{"ok": true})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
