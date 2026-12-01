package main

import (
	"fmt"
	"net"

	"hop.computer/hop/authgrants"
	"hop.computer/hop/certs"
)

// startTarget wires up the target instance with a recording adder that
// emits agMap events to the target pane — and flags V8 violations by
// correlating stored grants against the principal's deny decisions.
func startTarget(state *demoState, bus *eventBus, prinTarget net.Conn) {
	// Admit everything at the target side. The vuln is about the
	// principal's check being bypassed, not the target's.
	admitter := func(i authgrants.Intent, cert *certs.Certificate) error {
		bus.target("target.checkIntent", fmt.Sprintf(
			"intent comm arrived: type=%s cmd=%q — admitting (target has no policy of its own in the paper)",
			typeOf(i), cmdOf(i)))
		return nil
	}

	adder := func(i *authgrants.Intent) error {
		cmd := cmdOf(*i)

		bus.target("agMap.AddAuthGrant", fmt.Sprintf(
			"storing grant: type=%s cmd=%q user=%q",
			typeOf(*i), cmd, i.TargetUsername))

		state.mu.Lock()
		denied := state.deniedByCmd[cmd]
		state.mu.Unlock()

		if denied {
			bus.targetWarn("V8",
				"principal's checkIntent returned an ERROR for this intent "+
					"(the user clicked DENY) — but principal.go:115-116 discarded it, "+
					"and the next line unconditionally forwarded the intent to the target. "+
					"The grant is now in agMap.")
			bus.targetWarn("INV-E",
				"explicit-approval invariant falsified: target stored a grant with NO "+
					"successful principal-side approval.")
		}
		return nil
	}

	go func() {
		err := authgrants.StartTargetInstance(prinTarget, nil, admitter, adder)
		if err != nil {
			bus.target("TARGET", fmt.Sprintf("instance exited: %v", err))
		}
	}()
}
