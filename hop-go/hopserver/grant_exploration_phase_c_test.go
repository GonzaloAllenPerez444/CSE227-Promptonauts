package hopserver

// Phase 4.1 Phase C — real L1 approval flow
// (grant_exploration_phase_b_c_plan.md §C).
//
// Where Phase A/B's `execAddGrant` short-circuits through
// `srv.agMap.AddAuthGrant`, Phase C drives the whole wire pipeline:
//
//    delegate ──IntentRequest──▶ principal ──IntentCommunication──▶ target
//    delegate ◀──ConfOrDenial── principal ◀────ConfOrDenial─────── target
//
// Each trace spins up a dedicated `net.Pipe` pair for each leg and a
// pair of goroutines running `StartPrincipalInstance` and
// `StartTargetInstance`. The runner is the delegate; it writes intents
// to `delDelegate` and reads responses off it. The principal's
// approver blocks on a trace-controlled channel so the op pool can
// drive approve/deny decisions deterministically.
//
// Ops (C-1 scope):
//   sendIntent    — WriteIntentRequest on delDelegate, read response async
//   approveNext   — pop head of pending queue, send nil decision
//   denyNext      — pop head of pending queue, send error decision
//
// Paper invariants asserted (C-2):
//   INV-E — a target install whose intent has no resolved principal
//           decision at trace end. Should NOT fire under GOMAXPROCS=1
//           because the principal's handleIntentRequest is sequential
//           (approver returns strictly before adder is invoked). Kept
//           as an oracle: a firing means a scheduling-induced race
//           slipped through, which is exactly what Phase D would
//           chase.
//   INV-G — a target install whose intent WAS resolved but with a
//           non-nil (deny) decision. V8 territory: principal.go:114-116
//           discards the approver error for follow-up intents, and
//           principal.go:96-105 fires vc(nil) whose return value is
//           ignored by our setupTarg. Firings prove the random stream
//           exercises V8 at a measurable rate.
//
// Correlation key (plan §C.5 option 1): intent.ExpTime, stamped with
// a per-trace monotonic nonce so no two sendIntents collide even when
// the fake clock is frozen.
//
// Reproducibility: separate RNG + seed from Phase A/B. Gate: PHASE_C=1
// (the real L1 pipeline costs ~100× over Phase A per the plan; keep it
// opt-in until CI budget is proved out).

import (
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"hop.computer/hop/authgrants"
	"hop.computer/hop/certs"
	"hop.computer/hop/core"
	"hop.computer/hop/keys"
	"hop.computer/hop/pkg/thunks"
)

// ---------- Ops ----------

type cOpKind int

const (
	cOpSendIntent cOpKind = iota
	cOpApproveNext
	cOpDenyNext
	cOpAdvanceClock
	// cOpReuseTubeDenyFollowup is a compound op: send an intent on the
	// same tube as prior intents (which is all sendIntents, since the
	// runner uses one delTube per trace), then immediately deny the
	// approval that materializes for it. This is the deliberate V8
	// trigger from plan §C.4 — approve-then-deny sequences surface
	// INV-G reliably instead of relying on the random mix.
	cOpReuseTubeDenyFollowup
)

type cOp struct {
	kind      cOpKind
	user      string
	pubIdx    int
	grantType authgrants.GrantType
	cmd       string
	ttl       time.Duration
	d         time.Duration
}

func (o cOp) String() string {
	switch o.kind {
	case cOpSendIntent:
		kind := "shell"
		cmd := ""
		if o.grantType == authgrants.Command {
			kind = "cmd"
			cmd = fmt.Sprintf(" %q", o.cmd)
		}
		return fmt.Sprintf("sendIntent(%s,%s%s, pub#%d, ttl=%v)", o.user, kind, cmd, o.pubIdx, o.ttl)
	case cOpApproveNext:
		return "approveNext"
	case cOpDenyNext:
		return "denyNext"
	case cOpAdvanceClock:
		return fmt.Sprintf("advanceClock(%v)", o.d)
	case cOpReuseTubeDenyFollowup:
		return fmt.Sprintf("reuseTubeDenyFollowup(%s, pub#%d, cmd=%q, ttl=%v)", o.user, o.pubIdx, o.cmd, o.ttl)
	}
	return "?"
}

// ---------- Trace state ----------

// pendingApproval: a single intent sitting in the principal's approver
// callback, waiting for the trace to resolve it via approveNext/denyNext.
//
// expTime doubles as the correlation key between the approver's firing
// and the target's eventual install (see plan §C.5 option 1). The
// runner stamps each intent with a unique ExpTime via nextSeq so
// two sendIntents with identical TTLs still correlate correctly.
type pendingApproval struct {
	expTime  time.Time
	intent   authgrants.Intent
	decision chan error
}

// targetInstall: one entry per adder() invocation at the target. The
// adder is the single source of truth for "a grant actually landed";
// C-2 joins this against `resolved` to fire INV-E / INV-G. No "when"
// field: a wall-clock read from the adder goroutine would race with
// advanceClock mutating thunks.TimeNow on the main goroutine (surfaced
// by Phase D under -race). The intent itself carries ExpTime, which
// is sufficient correlation metadata.
type targetInstall struct {
	intent authgrants.Intent
}

// phaseCRunner is self-contained — no composition with Phase A/B's
// runner, since the state machine differs materially (ops are async,
// the shadow needs both principal- and target-side projections). Shared
// paperTally plumbing lives in the Phase A/B file.
type phaseCRunner struct {
	t    *testing.T
	seed uint64
	rng  *rand.Rand

	users []string
	pubs  []keys.DHPublicKey

	sni certs.Name
	srv *HopServer

	delConn, delDelegate net.Conn // delegate <-> principal
	prinConn, prinTarget net.Conn // principal <-> target

	// Goroutines started by the runner: principal, target, plus one
	// delivery goroutine per sendIntent. All counted here so teardown
	// can wg.Wait() exactly once.
	wg sync.WaitGroup

	// teardownCh is closed to signal all approver / delivery goroutines
	// to bail. Closing is the single teardown trigger; everything else
	// derives from it. (Plan §C.10 — guards the approver deadlock.)
	teardownCh chan struct{}

	// pendCh receives from the approver callback. approveNext/denyNext
	// receive from it with a small timeout to tolerate the scheduler
	// gap between IntentRequest write and approver entry.
	pendCh chan *pendingApproval

	// resolved maps ExpTime → decision error (nil = approve). Immutable
	// per intent after insertion. The adder reads this in C-2 to fire
	// INV-E / INV-G; in C-1 it's recorded but unused by assertions.
	resolvedMu sync.Mutex
	resolved   map[time.Time]error

	// installs is the target-side log keyed by ExpTime. Written by
	// adder(); read by C-2 assertions.
	installsMu sync.Mutex
	installs   map[time.Time]*targetInstall

	// nextSeq makes every sendIntent produce a unique ExpTime even when
	// the fake clock is frozen between two ops with identical TTLs.
	nextSeq atomic.Int64

	// outstandingWrites: # of sendIntents fired whose delivery goroutine
	// has not yet completed. Used by teardown to drain any unread
	// responses before closing pipes.
	outstandingWrites atomic.Int64

	trace         []cOp
	paperFindings []paperFinding
	strictPaper   bool

	// deliberateV8Attempts counts cOpReuseTubeDenyFollowup ops that
	// successfully reached the deny step. When the sweep summary shows
	// INV-G firings ≥ deliberateV8Attempts, every deliberate trigger
	// produced a real V8 install at the target, i.e. V8 is fully
	// reproducible from the op stream.
	deliberateV8Attempts int

	// numGoroutinesAtStart is captured in newPhaseCRunner for leak checks.
	numGoroutinesAtStart int
}

// phaseCSNI is the single-target SNI used in C-1. Multi-target Phase C
// is out of scope: INV-E / INV-G are per-pipe-pair invariants, and
// cross-target routing (INV-C) is already covered by Phase B's
// shadow fabrication.
const phaseCSNI = "target-c"

func newPhaseCRunner(t *testing.T, seed uint64) *phaseCRunner {
	t.Helper()
	// Separate RNG from Phase A/B so Phase C's seed space is independent.
	rng := rand.New(rand.NewPCG(seed, 0xC))

	r := &phaseCRunner{
		t:                    t,
		seed:                 seed,
		rng:                  rng,
		users:                []string{"alice", "bob"},
		pubs:                 make([]keys.DHPublicKey, 3),
		sni:                  certs.RawStringName(phaseCSNI),
		srv:                  newTestServer(t),
		teardownCh:           make(chan struct{}),
		pendCh:               make(chan *pendingApproval, 16),
		resolved:             make(map[time.Time]error),
		installs:             make(map[time.Time]*targetInstall),
		strictPaper:          os.Getenv("CHECK_PAPER_INV") != "",
		numGoroutinesAtStart: runtime.NumGoroutine(),
	}
	for i := range r.pubs {
		r.pubs[i] = l2TestPubKey()
	}

	r.delConn, r.delDelegate = net.Pipe()
	r.prinConn, r.prinTarget = net.Pipe()

	r.startPrincipal()
	r.startTarget()
	return r
}

// startPrincipal spins the real StartPrincipalInstance in a goroutine.
// The approver mirrors s4-demo/principal.go: push onto pendCh, block
// on decision or teardown. setupTarg returns prinConn and invokes vc
// to fire the first intent's checkIntent callback in the first-call
// branch of principal.go (matches S4 harness exactly).
func (r *phaseCRunner) startPrincipal() {
	approver := func(i authgrants.Intent, _ *certs.Certificate) error {
		pend := &pendingApproval{
			expTime:  i.ExpTime,
			intent:   i,
			decision: make(chan error, 1),
		}
		// Push. If teardown fires first, discard and return a teardown
		// error so the principal's loop exits via the WriteIntentDenied
		// path in doIntentRequestChecks.
		select {
		case r.pendCh <- pend:
		case <-r.teardownCh:
			return fmt.Errorf("phaseC: teardown during approver push")
		}
		// Wait for decision.
		select {
		case d := <-pend.decision:
			return d
		case <-r.teardownCh:
			return fmt.Errorf("phaseC: teardown during approver decision")
		}
	}
	setupTarg := func(_ core.URL, vc authgrants.AdditionalVerifyCallback) (net.Conn, error) {
		if vc != nil {
			_ = vc(nil) // mirror s4-demo: fire the first-intent approver here
		}
		return r.prinConn, nil
	}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		_ = authgrants.StartPrincipalInstance(r.delConn, approver, setupTarg)
		// Per S4 test pattern: after principal loop exits, close its
		// side of the principal↔target pipe so the target loop can
		// unblock from ReadIntentCommunication.
		_ = r.prinConn.Close()
	}()
}

// startTarget spins StartTargetInstance. admitter accepts everything
// (S4/S7 position — the vuln is principal-side, not target-side).
// adder records the install AND drives the real HopServer state so
// Phase A/B assertions remain applicable if a C-2 extension reuses
// drainGrants / checkCmd ops.
func (r *phaseCRunner) startTarget() {
	admitter := func(i authgrants.Intent, _ *certs.Certificate) error { return nil }
	adder := func(i *authgrants.Intent) error {
		r.installsMu.Lock()
		r.installs[i.ExpTime] = &targetInstall{intent: *i}
		r.installsMu.Unlock()
		// Mirror into the real HopServer. Reuses production's
		// NoSession stamping (same as (*HopServer).AddAuthGrant in
		// hopserver.go — see grant_scenario_s6_binding_audit_test.go:65).
		r.srv.agMap.AddAuthGrant(i, authgrants.PrincipalID(NoSession))
		r.srv.keyStore.AddKey(i.DelegateCert.PublicKey)
		return nil
	}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		_ = authgrants.StartTargetInstance(r.prinTarget, nil, admitter, adder)
	}()
}

// setResolved records a principal-side decision indexed by ExpTime.
// C-2 reads this to fire INV-E / INV-G.
func (r *phaseCRunner) setResolved(expTime time.Time, decision error) {
	r.resolvedMu.Lock()
	r.resolved[expTime] = decision
	r.resolvedMu.Unlock()
}

// flagPaper is a thin copy of Phase A/B's — findings live on this
// runner and get merged into the shared paperTally at trace end.
func (r *phaseCRunner) flagPaper(inv, msg string, args ...any) {
	detail := fmt.Sprintf(msg, args...)
	r.paperFindings = append(r.paperFindings, paperFinding{
		inv: inv, opIdx: len(r.trace) - 1, detail: detail,
	})
	if r.strictPaper {
		panic(fmt.Sprintf("PAPER INVARIANT VIOLATION: %s: %s", inv, detail))
	}
}

// ---------- Op generation ----------

func (r *phaseCRunner) genOp() cOp {
	// Weight sendIntent high so the trace produces work; approveNext
	// heavier than denyNext so pending doesn't pile up when approve/deny
	// miss the scheduler window. advanceClock is cheap and useful.
	type w struct {
		kind cOpKind
		w    int
	}
	weights := []w{
		{cOpSendIntent, 35},
		{cOpApproveNext, 30},
		{cOpDenyNext, 15},
		{cOpAdvanceClock, 15},
		// reuseTubeDenyFollowup at 5% keeps the op pool dominated by
		// random interleavings (which still surface V8 at ~40%) while
		// providing a reliable per-firing V8 trigger for stress sweeps.
		{cOpReuseTubeDenyFollowup, 5},
	}
	total := 0
	for _, x := range weights {
		total += x.w
	}
	pick := r.rng.IntN(total)
	var kind cOpKind
	for _, x := range weights {
		if pick < x.w {
			kind = x.kind
			break
		}
		pick -= x.w
	}

	o := cOp{kind: kind}
	o.user = r.users[r.rng.IntN(len(r.users))]
	o.pubIdx = r.rng.IntN(len(r.pubs))

	switch kind {
	case cOpSendIntent, cOpReuseTubeDenyFollowup:
		if r.rng.IntN(2) == 0 {
			o.grantType = authgrants.Command
			cmds := []string{"ls", "date", "whoami", "cat-a"}
			o.cmd = cmds[r.rng.IntN(len(cmds))]
		} else {
			o.grantType = authgrants.Shell
		}
		ttls := []time.Duration{10 * time.Second, 1 * time.Minute, 5 * time.Minute, 20 * time.Minute}
		o.ttl = ttls[r.rng.IntN(len(ttls))]
	case cOpAdvanceClock:
		ds := []time.Duration{5 * time.Second, 30 * time.Second, 2 * time.Minute, 10 * time.Minute}
		o.d = ds[r.rng.IntN(len(ds))]
	}
	return o
}

// ---------- Op execution ----------

func (r *phaseCRunner) exec(o cOp) {
	r.trace = append(r.trace, o)
	switch o.kind {
	case cOpSendIntent:
		r.execSendIntent(o)
	case cOpApproveNext:
		r.execApproveNext()
	case cOpDenyNext:
		r.execDenyNext()
	case cOpAdvanceClock:
		advanceClock(o.d)
	case cOpReuseTubeDenyFollowup:
		r.execReuseTubeDenyFollowup(o)
	}
}

// execReuseTubeDenyFollowup is the deliberate V8 trigger. It sends an
// intent (which flows through the same delTube as prior intents in the
// trace — follow-up when at least one prior sendIntent exists, first-
// intent-on-tube when not) and then blocks up to 100ms waiting for the
// approver to push the matching pending onto pendCh. When it arrives,
// deny it. Per V8 (principal.go:114-116 for follow-ups and
// principal.go:96-105's ignored vc return for first-intents), the
// target will store the grant anyway and INV-G will fire at checkC2.
//
// Blocking (not select-with-default like approveNext/denyNext) is
// intentional: we just issued the sendIntent, so a pending WILL arrive
// once the scheduler runs the principal. A 100ms ceiling guards
// against runtime hiccups.
func (r *phaseCRunner) execReuseTubeDenyFollowup(o cOp) {
	// Fire the intent first so the principal's approver has something
	// to push.
	r.execSendIntent(cOp{
		kind:      cOpSendIntent,
		user:      o.user,
		pubIdx:    o.pubIdx,
		grantType: o.grantType,
		cmd:       o.cmd,
		ttl:       o.ttl,
	})
	select {
	case pend := <-r.pendCh:
		err := fmt.Errorf("deliberate-V8-deny expTime=%v", pend.expTime)
		r.setResolved(pend.expTime, err)
		pend.decision <- err
		r.deliberateV8Attempts++
	case <-time.After(20 * time.Millisecond):
		// Principal is still processing a prior unresolved intent;
		// our Write is sitting behind it. The intent remains queued
		// and will likely be picked up by a later approveNext/denyNext
		// op. Teardown cleans up any stragglers.
	}
}

// execSendIntent fires a goroutine that writes IntentRequest and reads
// the eventual ConfOrDenial back. The op returns synchronously as soon
// as the goroutine is launched; the actual pipeline progress is driven
// by subsequent approveNext/denyNext ops.
//
// ExpTime is stamped with a per-trace monotonic nonce so correlation by
// ExpTime (plan §C.5 option 1) is injective even across identical TTLs
// on a frozen fake clock.
func (r *phaseCRunner) execSendIntent(o cOp) {
	pub := r.pubs[o.pubIdx]
	// Nonce in SECONDS, not nanoseconds: authgrants.Intent serializes
	// ExpTime via Unix() (messages.go:194), stripping sub-second
	// precision on the wire. A nanosecond nonce collides on the target
	// side when two sendIntents share a TTL on a frozen fake clock —
	// which silently undercounted the install map before this fix.
	// 1s spacing × max traceLen=12 = 12s bump, well inside the 10s
	// minimum TTL.
	nonce := time.Duration(r.nextSeq.Add(1)) * time.Second
	expTime := thunks.TimeNow().Add(o.ttl).Add(nonce)
	intent := authgrants.Intent{
		GrantType:      o.grantType,
		TargetPort:     7777,
		StartTime:      thunks.TimeNow(),
		ExpTime:        expTime,
		TargetSNI:      r.sni,
		TargetUsername: o.user,
		DelegateCert:   l2TestCert(pub),
		AssociatedData: authgrants.GrantData{
			CommandGrantData: authgrants.CommandGrantData{Cmd: o.cmd},
		},
	}

	r.outstandingWrites.Add(1)
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		defer r.outstandingWrites.Add(-1)

		if err := authgrants.WriteIntentRequest(r.delDelegate, intent); err != nil {
			// Expected during teardown; not a finding.
			return
		}
		// Read response. Will unblock on teardown via delDelegate.Close().
		_, _ = authgrants.ReadConfOrDenial(r.delDelegate)
		// C-1 does nothing with the response. C-2 will correlate response
		// MsgType against resolved[expTime] for an additional cross-check.
	}()
}

// popPending pops a pending approval if one is outstanding.
//
// Two cases:
//  1. No sendIntent is in flight (resolvedCount == writeCount): return
//     nil immediately so the op is a no-op. Avoids the 50ms timeout
//     cost that dominated the sweep at ~125 ms/trace.
//  2. A sendIntent fired but the approver hasn't pushed onto pendCh
//     yet (scheduler gap on GOMAXPROCS=1). Wait up to a few ms; the
//     principal's Read + approver push is sub-ms once scheduled.
//
// nextSeq is the total sendIntents ever issued; len(resolved) is the
// total approve/deny ops that landed a pending. The difference is the
// number of pendings currently somewhere between "about to be pushed"
// and "already in pendCh buffer."
func (r *phaseCRunner) popPending() *pendingApproval {
	writes := r.nextSeq.Load()
	r.resolvedMu.Lock()
	resolved := int64(len(r.resolved))
	r.resolvedMu.Unlock()
	if resolved >= writes {
		// No outstanding write. Try a non-blocking receive only, so
		// nothing stuck in the buffer gets starved. Most of the time
		// this returns nil immediately.
		select {
		case pend := <-r.pendCh:
			return pend
		default:
			return nil
		}
	}
	// Outstanding write exists. Give it a brief moment to materialize.
	select {
	case pend := <-r.pendCh:
		return pend
	case <-time.After(5 * time.Millisecond):
		return nil
	}
}

func (r *phaseCRunner) execApproveNext() {
	pend := r.popPending()
	if pend == nil {
		return
	}
	r.setResolved(pend.expTime, nil)
	pend.decision <- nil
}

func (r *phaseCRunner) execDenyNext() {
	pend := r.popPending()
	if pend == nil {
		return
	}
	err := fmt.Errorf("trace-deny expTime=%v", pend.expTime)
	r.setResolved(pend.expTime, err)
	pend.decision <- err
}

// ---------- Trace-end settlement + C-2 assertions ----------

// settle waits until the pipeline has quiesced — no new principal
// decisions and no new target installs for a few sampling intervals,
// or until timeout. Required before the C-2 cross-check because
// decisions and installs land on separate goroutines after the last op
// returns from exec().
//
// Termination is monotone: any progress resets the stability counter.
// Under GOMAXPROCS=1 with 8-op traces the pipeline is typically
// quiescent within a few milliseconds.
func (r *phaseCRunner) settle(timeout time.Duration) {
	deadline := time.Now().Add(timeout)
	prevI, prevR := -1, -1
	stableTicks := 0
	for time.Now().Before(deadline) {
		r.installsMu.Lock()
		ni := len(r.installs)
		r.installsMu.Unlock()
		r.resolvedMu.Lock()
		nr := len(r.resolved)
		r.resolvedMu.Unlock()
		// Stability across 3 polls is quiescence: if an approver were
		// about to push, if an adder were about to install, one of the
		// counts would have moved in 6ms. Requiring "all writes
		// resolved" would stall when the trace ended with an
		// outstanding pending (approver blocked on its decision chan,
		// waiting for an approveNext/denyNext that will never come).
		if ni == prevI && nr == prevR {
			stableTicks++
			if stableTicks >= 3 {
				return
			}
		} else {
			stableTicks = 0
		}
		prevI, prevR = ni, nr
		time.Sleep(2 * time.Millisecond)
	}
}

// checkPaperInvC2 fires INV-E / INV-G findings by joining installs
// against resolved. Called after settle(), before teardown — the
// teardown path intentionally breaks these invariants (approver bails
// via teardownCh without populating resolved), so running assertions
// then would produce spurious firings.
func (r *phaseCRunner) checkPaperInvC2() {
	r.installsMu.Lock()
	installsSnap := make(map[time.Time]*targetInstall, len(r.installs))
	for k, v := range r.installs {
		installsSnap[k] = v
	}
	r.installsMu.Unlock()
	r.resolvedMu.Lock()
	resolvedSnap := make(map[time.Time]error, len(r.resolved))
	for k, v := range r.resolved {
		resolvedSnap[k] = v
	}
	r.resolvedMu.Unlock()

	for exp, ti := range installsSnap {
		dec, ok := resolvedSnap[exp]
		if !ok {
			r.flagPaper("INV-E",
				"target stored grant for intent with no resolved principal decision (expTime=%v type=%v cmd=%q)",
				exp, ti.intent.GrantType, cmdOfIntent(ti.intent))
			continue
		}
		if dec != nil {
			r.flagPaper("INV-G",
				"target stored grant despite principal deny (expTime=%v type=%v cmd=%q decision=%v)",
				exp, ti.intent.GrantType, cmdOfIntent(ti.intent), dec)
		}
	}
}

// cmdOfIntent is a Phase C-local helper. Mirrors s4-demo/principal.go
// cmdOf — keeps the Phase A/B file untouched.
func cmdOfIntent(i authgrants.Intent) string {
	if i.GrantType == authgrants.Shell {
		return "<shell>"
	}
	return i.AssociatedData.CommandGrantData.Cmd
}

// ---------- Teardown ----------

// teardown unwinds a trace. The order matters:
//
//  1. Signal teardown — unblocks any approver goroutine still sitting on
//     pendCh push or decision receive. Approver returns a teardown error;
//     principal writes IntentDenied back to delegate and loops.
//
//  2. Drain pendCh in case approve/deny ops fell behind. Any pending
//     left here would otherwise keep an approver goroutine alive
//     indefinitely.
//
//  3. Close delDelegate — principal's ReadIntentRequest returns EOF,
//     principal.run exits, StartPrincipalInstance returns, which (per
//     the goroutine body in startPrincipal) closes prinConn, which
//     unblocks the target's ReadIntentCommunication.
//
//  4. wg.Wait() — covers principal, target, and all in-flight
//     sendIntent delivery goroutines. Any ReadConfOrDenial still
//     blocked unblocks via the delDelegate close in step 3.
//
// Returns the net goroutine delta vs. construction time. A persistent
// positive delta across many traces signals a leak.
func (r *phaseCRunner) teardown() int {
	close(r.teardownCh)

	// Drain any pendings that never saw an approve/deny. The approver
	// is now unblocked via teardownCh so these won't be re-added.
drain:
	for {
		select {
		case pend := <-r.pendCh:
			// Approver is already returning on teardownCh; feeding
			// decision here is defensive in case it raced into the
			// decision select before noticing the close.
			select {
			case pend.decision <- fmt.Errorf("teardown"):
			default:
			}
		default:
			break drain
		}
	}

	_ = r.delDelegate.Close()
	// delConn is closed implicitly when principal exits; closing
	// explicitly here would race with the principal's write-back path.

	done := make(chan struct{})
	go func() {
		r.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		r.t.Errorf("seed=0x%x: teardown timed out waiting on %d goroutines",
			r.seed, runtime.NumGoroutine()-r.numGoroutinesAtStart)
	}

	// Belt-and-braces: close prinTarget in case target somehow didn't
	// exit via the prinConn close. (ReadIntentCommunication on a closed
	// pipe returns io.EOF; the StartTargetInstance defer closes pc.)
	_ = r.prinTarget.Close()

	return runtime.NumGoroutine() - r.numGoroutinesAtStart
}

// ---------- Trace driver ----------

func (r *phaseCRunner) run(length int) (violation string, panicked bool) {
	defer func() {
		if rec := recover(); rec != nil {
			violation = fmt.Sprint(rec)
			panicked = true
		}
	}()
	for i := 0; i < length; i++ {
		r.exec(r.genOp())
	}
	return "", false
}

func (r *phaseCRunner) replay() string {
	var sb []byte
	sb = append(sb, fmt.Sprintf("seed=0x%x trace (len=%d):\n", r.seed, len(r.trace))...)
	for i, o := range r.trace {
		sb = append(sb, fmt.Sprintf("  [%d] %s\n", i, o)...)
	}
	return string(sb)
}

// ---------- Tests ----------

// TestExplorationPhaseC is the Phase C-1 smoke sweep. Gated on
// PHASE_C=1 because the real L1 pipeline costs ~100× over Phase A per
// plan §C.7. Default cadence 200 traces × 8 ops matches Phase A's
// default sweep size.
//
// Exit criterion (plan §Sequencing C-1): completes under ~2s, no
// goroutine leak, no panics.
func TestExplorationPhaseC(t *testing.T) {
	if os.Getenv("PHASE_C") == "" {
		t.Skip("set PHASE_C=1 to run the Phase C real-pipeline sweep")
	}
	// Plan §C.10: pin single-threaded scheduling so adder vs. approver
	// return order is deterministic. This is a documented limitation
	// that Phase D (concurrent) would relax.
	t.Setenv("GOMAXPROCS", "1")

	const numTraces = 200
	const traceLen = 8

	var baseSeed uint64 = 0xc0ffeec
	if s := os.Getenv("RANDOM_SEED_BASE"); s != "" {
		if v, err := strconv.ParseUint(s, 0, 64); err == nil {
			baseSeed = v
		}
	}

	start := time.Now()
	baselineGoroutines := runtime.NumGoroutine()
	paper := newPaperTally()
	totalSendIntents := 0
	totalInstalls := 0

	for i := 0; i < numTraces; i++ {
		seed := baseSeed ^ uint64(i)*0x9E3779B97F4A7C15
		func() {
			defer resetClock()
			setClock(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC))

			r := newPhaseCRunner(t, seed)
			violation, panicked := r.run(traceLen)
			// Settle BEFORE checking C-2 invariants: the last few ops'
			// decisions and installs may still be propagating down the
			// pipeline when run() returns.
			r.settle(200 * time.Millisecond)
			r.checkPaperInvC2()
			paper.record(seed, r.paperFindings)
			totalSendIntents += int(r.nextSeq.Load())
			r.installsMu.Lock()
			totalInstalls += len(r.installs)
			r.installsMu.Unlock()
			leak := r.teardown()

			if panicked {
				t.Fatalf("seed=0x%x (trace %d/%d) panicked: %s\n%s",
					seed, i, numTraces, violation, r.replay())
			}
			if violation != "" {
				t.Fatalf("seed=0x%x (trace %d/%d) violated: %s\n%s",
					seed, i, numTraces, violation, r.replay())
			}
			if leak > 2 {
				t.Logf("seed=0x%x: leak=%d goroutines at teardown", seed, leak)
			}
		}()

		// Every 50 traces: check that goroutine count hasn't climbed
		// monotonically (plan §C.10 — protects against accumulating
		// leaks that per-trace tolerance would hide).
		if i > 0 && i%50 == 0 {
			runtime.GC()
			cur := runtime.NumGoroutine()
			if cur > baselineGoroutines+20 {
				t.Fatalf("goroutine count climbed from %d (start) to %d at trace %d — suspected leak",
					baselineGoroutines, cur, i)
			}
		}
	}

	elapsed := time.Since(start)
	runtime.GC()
	finalGoroutines := runtime.NumGoroutine()
	t.Logf("phase C: %d traces × %d ops in %v, goroutines %d→%d, sendIntents=%d installs=%d",
		numTraces, traceLen, elapsed, baselineGoroutines, finalGoroutines,
		totalSendIntents, totalInstalls)
	paper.logSummary(t, numTraces, traceLen)
	if finalGoroutines > baselineGoroutines+10 {
		t.Fatalf("goroutine leak suspected: %d → %d (drift=%d)",
			baselineGoroutines, finalGoroutines, finalGoroutines-baselineGoroutines)
	}
}

// TestExplorationPhaseCStress — long-run variant, 2000 traces × 12 ops,
// per plan §C.9 and §Sequencing C-3. Gated on both PHASE_C=1 and
// EXPLORE_STRESS=1 (the stress toggle Phase A/B already uses). Reports
// both the INV-G rate and the deliberate V8 attempts totaled across
// the sweep, so §4.1's "random exercises V8 at a measurable rate"
// claim is quantified.
func TestExplorationPhaseCStress(t *testing.T) {
	if os.Getenv("PHASE_C") == "" {
		t.Skip("set PHASE_C=1 to run Phase C")
	}
	if os.Getenv("EXPLORE_STRESS") == "" {
		t.Skip("set EXPLORE_STRESS=1 for the long sweep")
	}
	t.Setenv("GOMAXPROCS", "1")

	const numTraces = 2000
	const traceLen = 12
	var baseSeed uint64 = 0xdeadc0ffee
	if s := os.Getenv("RANDOM_SEED_BASE"); s != "" {
		if v, err := strconv.ParseUint(s, 0, 64); err == nil {
			baseSeed = v
		}
	}

	start := time.Now()
	baselineGoroutines := runtime.NumGoroutine()
	paper := newPaperTally()
	totalSendIntents := 0
	totalInstalls := 0
	totalDeliberateV8 := 0

	for i := 0; i < numTraces; i++ {
		seed := baseSeed ^ uint64(i)*0x9E3779B97F4A7C15
		func() {
			defer resetClock()
			setClock(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC))

			r := newPhaseCRunner(t, seed)
			violation, panicked := r.run(traceLen)
			r.settle(200 * time.Millisecond)
			r.checkPaperInvC2()
			paper.record(seed, r.paperFindings)
			totalSendIntents += int(r.nextSeq.Load())
			r.installsMu.Lock()
			totalInstalls += len(r.installs)
			r.installsMu.Unlock()
			totalDeliberateV8 += r.deliberateV8Attempts
			r.teardown()

			if panicked {
				t.Fatalf("seed=0x%x (trace %d/%d) panicked: %s\n%s",
					seed, i, numTraces, violation, r.replay())
			}
			if violation != "" {
				t.Fatalf("seed=0x%x (trace %d/%d) violated: %s\n%s",
					seed, i, numTraces, violation, r.replay())
			}
		}()
		if i > 0 && i%500 == 0 {
			runtime.GC()
			cur := runtime.NumGoroutine()
			if cur > baselineGoroutines+20 {
				t.Fatalf("goroutine count climbed from %d (start) to %d at trace %d — suspected leak",
					baselineGoroutines, cur, i)
			}
		}
	}

	elapsed := time.Since(start)
	runtime.GC()
	finalGoroutines := runtime.NumGoroutine()
	t.Logf("phase C stress: %d traces × %d ops in %v, goroutines %d→%d, sendIntents=%d installs=%d deliberateV8=%d",
		numTraces, traceLen, elapsed, baselineGoroutines, finalGoroutines,
		totalSendIntents, totalInstalls, totalDeliberateV8)
	paper.logSummary(t, numTraces, traceLen)
	if finalGoroutines > baselineGoroutines+10 {
		t.Fatalf("goroutine leak suspected: %d → %d (drift=%d)",
			baselineGoroutines, finalGoroutines, finalGoroutines-baselineGoroutines)
	}
}

// TestPhaseCS4Replay is a C-2 oracle test: fix the op sequence so it
// matches S4's deterministic V8 trace (approve intent-1, deny intent-2)
// and assert INV-G fires exactly once. If this test ever stops firing
// INV-G, the V8 code path at principal.go:114-116 has been fixed —
// which would be a code change, not a test failure.
func TestPhaseCS4Replay(t *testing.T) {
	if os.Getenv("PHASE_C") == "" {
		t.Skip("set PHASE_C=1 to run Phase C")
	}
	t.Setenv("GOMAXPROCS", "1")
	defer resetClock()
	setClock(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC))

	r := newPhaseCRunner(t, 0x54)
	// Both intents must share TargetURL (same SNI + user + port) so the
	// principal takes the else-branch (V8) on intent-2. All sendIntents
	// in this runner already share SNI and port; user alignment is
	// controlled by the op spec.
	r.exec(cOp{kind: cOpSendIntent, user: "alice", pubIdx: 0,
		grantType: authgrants.Command, cmd: "echo one", ttl: 5 * time.Minute})
	r.exec(cOp{kind: cOpApproveNext})
	r.exec(cOp{kind: cOpSendIntent, user: "alice", pubIdx: 1,
		grantType: authgrants.Shell, ttl: 5 * time.Minute})
	r.exec(cOp{kind: cOpDenyNext})

	r.settle(500 * time.Millisecond)
	r.checkPaperInvC2()

	// Expect exactly one INV-G firing: the denied intent-2's grant lands
	// at the target anyway. INV-E must NOT fire — both decisions resolved.
	var invG, invE int
	for _, f := range r.paperFindings {
		switch f.inv {
		case "INV-G":
			invG++
		case "INV-E":
			invE++
		}
	}
	if invG != 1 {
		t.Errorf("TestPhaseCS4Replay: expected INV-G to fire exactly once, got %d\nfindings: %+v",
			invG, r.paperFindings)
	}
	if invE != 0 {
		t.Errorf("TestPhaseCS4Replay: INV-E should not fire under GOMAXPROCS=1, got %d", invE)
	}

	leak := r.teardown()
	if leak > 2 {
		t.Fatalf("goroutine leak after S4-replay: %d", leak)
	}
}

// TestPhaseCPlumbingSmoke is a fast one-trace sanity test gated by the
// same PHASE_C=1 flag. Useful for iterating on the harness without
// running the full 200-trace sweep. Writes one intent, approves it,
// expects a target install and no goroutine leak.
func TestPhaseCPlumbingSmoke(t *testing.T) {
	if os.Getenv("PHASE_C") == "" {
		t.Skip("set PHASE_C=1 to run Phase C")
	}
	defer resetClock()
	setClock(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC))

	r := newPhaseCRunner(t, 0x5107)
	r.exec(cOp{
		kind:      cOpSendIntent,
		user:      "alice",
		pubIdx:    0,
		grantType: authgrants.Command,
		cmd:       "ls",
		ttl:       5 * time.Minute,
	})
	r.exec(cOp{kind: cOpApproveNext})
	// Give the pipeline a beat to deliver the response + adder.
	// The ReadConfOrDenial on the delegate side synchronizes the
	// delegate goroutine's exit, but the adder runs on the target
	// goroutine which is upstream — once ReadConfOrDenial returns the
	// adder has already fired.
	deadline := time.Now().Add(1 * time.Second)
	for time.Now().Before(deadline) {
		r.installsMu.Lock()
		n := len(r.installs)
		r.installsMu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	r.installsMu.Lock()
	installCount := len(r.installs)
	r.installsMu.Unlock()
	if installCount != 1 {
		t.Fatalf("expected 1 target install after approve, got %d", installCount)
	}

	leak := r.teardown()
	if leak > 2 {
		t.Fatalf("goroutine leak after smoke trace: %d", leak)
	}
}

// Compile-time guards — these keep imports honest if the runner is
// temporarily simplified during development.
var _ = io.EOF
var _ = errors.New
