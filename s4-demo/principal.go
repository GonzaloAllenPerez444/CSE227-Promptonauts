package main

import (
	"fmt"
	"net"

	"hop.computer/hop/authgrants"
	"hop.computer/hop/certs"
	"hop.computer/hop/core"
)

// startPrincipal wires up the UI-bound approver callback and runs
// authgrants.StartPrincipalInstance on delConn.
//
// The approver blocks on a per-intent channel until the UI resolves it.
// The setupTarg callback returns prinConn, exactly as the S4 test does.
func startPrincipal(state *demoState, bus *eventBus, delConn, prinConn net.Conn) {
	approver := func(i authgrants.Intent, cert *certs.Certificate) error {
		cmd := cmdOf(i)

		pend := &pendingApproval{
			ID:       state.nextID.Add(1),
			Intent:   i,
			decision: make(chan error, 1),
		}
		state.mu.Lock()
		state.pending[pend.ID] = pend
		state.mu.Unlock()

		bus.principalLevel("APPROVAL_PENDING", fmt.Sprintf(
			"approval needed — delegate wants to run cmd=%q on target (intent #%d)",
			cmd, pend.ID), "warn")
		bus.publish(event{
			Stream:  "principal",
			Tag:     "PENDING",
			Message: fmt.Sprintf(`{"id":%d,"cmd":%q,"type":"%s"}`, pend.ID, cmd, typeOf(i)),
			Level:   "pending",
		})

		// Block until the UI resolves.
		decision := <-pend.decision

		state.mu.Lock()
		delete(state.pending, pend.ID)
		if decision != nil {
			state.deniedByCmd[cmd] = true
		}
		state.mu.Unlock()

		if decision != nil {
			bus.principalLevel("APPROVAL_RESULT", fmt.Sprintf(
				"✗ DENY intent #%d (cmd=%q): %v", pend.ID, cmd, decision), "bad")
		} else {
			bus.principalLevel("APPROVAL_RESULT", fmt.Sprintf(
				"✓ APPROVE intent #%d (cmd=%q)", pend.ID, cmd), "ok")
		}
		return decision
	}

	setupTarg := func(u core.URL, vc authgrants.AdditionalVerifyCallback) (net.Conn, error) {
		// Production discards vc's return; S4 test matches that behavior. We
		// invoke vc so the FIRST intent's approver fires here, not in the
		// else branch at principal.go:115.
		if vc != nil {
			_ = vc(nil)
		}
		return prinConn, nil
	}

	go func() {
		err := authgrants.StartPrincipalInstance(delConn, approver, setupTarg)
		if err != nil {
			bus.principalLevel("PRINCIPAL", fmt.Sprintf("instance exited: %v", err), "warn")
		}
	}()
}

func cmdOf(i authgrants.Intent) string {
	if i.GrantType == authgrants.Shell {
		return "<shell>"
	}
	return i.AssociatedData.CommandGrantData.Cmd
}

func typeOf(i authgrants.Intent) string {
	switch i.GrantType {
	case authgrants.Shell:
		return "Shell"
	case authgrants.Command:
		return "Command"
	case authgrants.LocalPF:
		return "LocalPF"
	case authgrants.RemotePF:
		return "RemotePF"
	}
	return "Unknown"
}
