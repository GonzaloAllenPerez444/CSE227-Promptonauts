package hopserver

// Phase 4.1 Phase D — concurrent real-pipeline exploration
// (grant_exploration_phase_b_c_plan.md §C.8).
//
// Phase C runs one (delegate ↔ principal ↔ target) pipeline per trace
// and issues ops sequentially. The principal's handleIntentRequest is
// single-threaded per pipeline, so the approver always returns before
// the adder fires — INV-E (install without a resolved decision) is
// unreachable by construction, regardless of GOMAXPROCS (confirmed
// via a direct runtime check: t.Setenv("GOMAXPROCS", "1") does NOT
// affect the scheduler mid-process).
//
// Phase D opens the gap: N pipelines share ONE HopServer's agMap and
// keyStore (mirroring production — each incoming hop session runs its
// own target instance against the server-wide agMap, see
// hopserver/session.go:184). Ops fire concurrently across pipelines.
// What we hope (or fear) to see:
//
//  1. agMap data races. agLock should prevent them; `go test -race`
//     confirms. Any firing is a code bug, not a model finding.
//  2. Shadow-model divergence under concurrent AddAuthGrant /
//     RemoveAuthgrants. The shadow is mutex-protected; assertions
//     happen at trace end (after settle), not per-op.
//  3. INV-E firings — an install landing before its approver resolves.
//     Still unlikely per-pipeline (each pipeline's principal is still
//     sequential), but cross-pipeline races on adder timing could
//     surface it. If it fires, that's the finding: a sub-ms window in
//     which the user-level approval decision is observable *after*
//     the grant has already materialized server-side.
//  4. Cross-pipeline drain anomalies (D-2 territory): principal P1's
//     approved grant drainable from P2's session. This is Candidate-2
//     residue — grants carry no principal binding (S6 finding at the
//     invariant layer). Phase D-1 scope stops short of asserting this
//     explicitly.
//
// Gate: PHASE_D=1. Add `-race` for the data-race check.

import (
	"fmt"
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

// ---------- Pipeline ----------

type pipeline struct {
	idx                  int
	delConn, delDelegate net.Conn
	prinConn, prinTarget net.Conn
	pendCh               chan *pendingApproval
	teardownCh           chan struct{}
}

// ---------- Trace state ----------

type phaseDRunner struct {
	t    *testing.T
	seed uint64
	rng  *rand.Rand

	users []string
	pubs  []keys.DHPublicKey

	sni certs.Name
	srv *HopServer // SHARED across pipelines

	pipelines []*pipeline

	wg sync.WaitGroup

	// resolved / installs are keyed by ExpTime (unique via nextSeq nonce).
	// Both are shared across all pipelines; mutex-protected.
	resolvedMu sync.Mutex
	resolved   map[time.Time]error
	installsMu sync.Mutex
	installs   map[time.Time]*targetInstall

	// Per-pipeline progress counters. A pipeline has an outstanding
	// pending iff writes[i] > resolvedPerPipe[i].
	writes          []atomic.Int64
	resolvedPerPipe []atomic.Int64

	// nextSeq is global — each sendIntent gets a globally-unique ExpTime
	// nonce. Matches Phase C's uniqueness guarantee.
	nextSeq atomic.Int64

	// traceMu guards trace append. ops run concurrently so the trace
	// log is multi-writer; we don't serialize ops, we serialize appends.
	traceMu sync.Mutex
	trace   []dOp

	paperFindingsMu sync.Mutex
	paperFindings   []paperFinding
	strictPaper     bool

	numGoroutinesAtStart int
}

// ---------- Ops ----------

type dOpKind int

const (
	dOpSendIntent dOpKind = iota
	dOpApproveNext
	dOpDenyNext
	dOpAdvanceClock
)

type dOp struct {
	kind        dOpKind
	pipelineIdx int
	user        string
	pubIdx      int
	grantType   authgrants.GrantType
	cmd         string
	ttl         time.Duration
	d           time.Duration
}

func (o dOp) String() string {
	switch o.kind {
	case dOpSendIntent:
		kind := "shell"
		cmd := ""
		if o.grantType == authgrants.Command {
			kind = "cmd"
			cmd = fmt.Sprintf(" %q", o.cmd)
		}
		return fmt.Sprintf("P%d.sendIntent(%s,%s%s, pub#%d, ttl=%v)", o.pipelineIdx, o.user, kind, cmd, o.pubIdx, o.ttl)
	case dOpApproveNext:
		return fmt.Sprintf("P%d.approveNext", o.pipelineIdx)
	case dOpDenyNext:
		return fmt.Sprintf("P%d.denyNext", o.pipelineIdx)
	case dOpAdvanceClock:
		return fmt.Sprintf("advanceClock(%v)", o.d)
	}
	return "?"
}

// ---------- Setup ----------

const (
	phaseDSNI     = "target-d"
	phaseDNumPipe = 4
)

func newPhaseDRunner(t *testing.T, seed uint64) *phaseDRunner {
	t.Helper()
	rng := rand.New(rand.NewPCG(seed, 0xD))

	r := &phaseDRunner{
		t:                    t,
		seed:                 seed,
		rng:                  rng,
		users:                []string{"alice", "bob"},
		pubs:                 make([]keys.DHPublicKey, 3),
		sni:                  certs.RawStringName(phaseDSNI),
		srv:                  newTestServer(t), // SHARED agMap/keyStore
		resolved:             make(map[time.Time]error),
		installs:             make(map[time.Time]*targetInstall),
		writes:               make([]atomic.Int64, phaseDNumPipe),
		resolvedPerPipe:      make([]atomic.Int64, phaseDNumPipe),
		strictPaper:          os.Getenv("CHECK_PAPER_INV") != "",
		numGoroutinesAtStart: runtime.NumGoroutine(),
	}
	for i := range r.pubs {
		r.pubs[i] = l2TestPubKey()
	}

	r.pipelines = make([]*pipeline, phaseDNumPipe)
	for i := 0; i < phaseDNumPipe; i++ {
		p := &pipeline{
			idx:        i,
			pendCh:     make(chan *pendingApproval, 16),
			teardownCh: make(chan struct{}),
		}
		p.delConn, p.delDelegate = net.Pipe()
		p.prinConn, p.prinTarget = net.Pipe()
		r.pipelines[i] = p
		r.startPrincipal(p)
		r.startTarget(p)
	}
	return r
}

// startPrincipal — same approver pattern as Phase C, but per-pipeline.
// Each pipeline's approver pushes to its OWN pendCh; ops that fire
// approveNext/denyNext name the pipeline they're resolving on.
func (r *phaseDRunner) startPrincipal(p *pipeline) {
	approver := func(i authgrants.Intent, _ *certs.Certificate) error {
		pend := &pendingApproval{
			expTime:  i.ExpTime,
			intent:   i,
			decision: make(chan error, 1),
		}
		select {
		case p.pendCh <- pend:
		case <-p.teardownCh:
			return fmt.Errorf("phaseD: teardown during approver push on p%d", p.idx)
		}
		select {
		case d := <-pend.decision:
			return d
		case <-p.teardownCh:
			return fmt.Errorf("phaseD: teardown during approver decision on p%d", p.idx)
		}
	}
	setupTarg := func(_ core.URL, vc authgrants.AdditionalVerifyCallback) (net.Conn, error) {
		if vc != nil {
			_ = vc(nil)
		}
		return p.prinConn, nil
	}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		_ = authgrants.StartPrincipalInstance(p.delConn, approver, setupTarg)
		_ = p.prinConn.Close()
	}()
}

// startTarget — each pipeline's adder writes to the shared agMap /
// keyStore. The shared installs map is also updated here (mutex-
// protected) so trace-end assertions see every install regardless of
// which pipeline produced it.
func (r *phaseDRunner) startTarget(p *pipeline) {
	admitter := func(i authgrants.Intent, _ *certs.Certificate) error { return nil }
	adder := func(i *authgrants.Intent) error {
		r.installsMu.Lock()
		r.installs[i.ExpTime] = &targetInstall{intent: *i}
		r.installsMu.Unlock()
		r.srv.agMap.AddAuthGrant(i, authgrants.PrincipalID(NoSession))
		r.srv.keyStore.AddKey(i.DelegateCert.PublicKey)
		return nil
	}
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		_ = authgrants.StartTargetInstance(p.prinTarget, nil, admitter, adder)
	}()
}

func (r *phaseDRunner) setResolved(pipelineIdx int, expTime time.Time, decision error) {
	r.resolvedMu.Lock()
	r.resolved[expTime] = decision
	r.resolvedMu.Unlock()
	r.resolvedPerPipe[pipelineIdx].Add(1)
}

func (r *phaseDRunner) flagPaper(inv, msg string, args ...any) {
	detail := fmt.Sprintf(msg, args...)
	r.paperFindingsMu.Lock()
	r.paperFindings = append(r.paperFindings, paperFinding{
		inv: inv, opIdx: len(r.trace) - 1, detail: detail,
	})
	r.paperFindingsMu.Unlock()
	if r.strictPaper {
		panic(fmt.Sprintf("PAPER INVARIANT VIOLATION: %s: %s", inv, detail))
	}
}

// ---------- Op generation ----------

func (r *phaseDRunner) genOp() dOp {
	type w struct {
		kind dOpKind
		w    int
	}
	weights := []w{
		{dOpSendIntent, 35},
		{dOpApproveNext, 30},
		{dOpDenyNext, 15},
		{dOpAdvanceClock, 20},
	}
	total := 0
	for _, x := range weights {
		total += x.w
	}
	pick := r.rng.IntN(total)
	var kind dOpKind
	for _, x := range weights {
		if pick < x.w {
			kind = x.kind
			break
		}
		pick -= x.w
	}

	o := dOp{kind: kind}
	o.pipelineIdx = r.rng.IntN(phaseDNumPipe)
	o.user = r.users[r.rng.IntN(len(r.users))]
	o.pubIdx = r.rng.IntN(len(r.pubs))

	switch kind {
	case dOpSendIntent:
		if r.rng.IntN(2) == 0 {
			o.grantType = authgrants.Command
			cmds := []string{"ls", "date", "whoami", "cat-a"}
			o.cmd = cmds[r.rng.IntN(len(cmds))]
		} else {
			o.grantType = authgrants.Shell
		}
		ttls := []time.Duration{10 * time.Second, 1 * time.Minute, 5 * time.Minute, 20 * time.Minute}
		o.ttl = ttls[r.rng.IntN(len(ttls))]
	case dOpAdvanceClock:
		ds := []time.Duration{5 * time.Second, 30 * time.Second, 2 * time.Minute, 10 * time.Minute}
		o.d = ds[r.rng.IntN(len(ds))]
	}
	return o
}

// ---------- Op execution ----------

// exec fires ops. sendIntent spawns a goroutine; approveNext/denyNext
// block briefly on the chosen pipeline's pendCh. advanceClock runs
// inline. Multiple concurrent ops across pipelines are the whole point
// here — advanceClock is the one global op and uses the process-wide
// thunks.TimeNow (shared across pipelines by design).
func (r *phaseDRunner) exec(o dOp) {
	r.traceMu.Lock()
	r.trace = append(r.trace, o)
	r.traceMu.Unlock()

	p := r.pipelines[o.pipelineIdx]
	switch o.kind {
	case dOpSendIntent:
		r.execSendIntent(p, o)
	case dOpApproveNext:
		r.execResolve(p, nil)
	case dOpDenyNext:
		err := fmt.Errorf("p%d-deny", p.idx)
		r.execResolve(p, err)
	case dOpAdvanceClock:
		// Not synchronizable across pipelines in flight — intents already
		// stamped keep their ExpTime, which is fine (ExpTime was set at
		// send time). This mirrors the real system: wall-clock advances
		// don't rewrite outstanding wire messages.
		advanceClock(o.d)
	}
}

func (r *phaseDRunner) execSendIntent(p *pipeline, o dOp) {
	pub := r.pubs[o.pubIdx]
	// Nonce in SECONDS: authgrants.Intent serializes ExpTime via Unix()
	// (messages.go:194), so sub-second nonces are stripped on the wire.
	// 1-second spacing keeps correlation injective even on a frozen
	// fake clock; max 8 ops per trace × 1s = 8s bump, well inside the
	// 10s minimum TTL.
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
	r.writes[p.idx].Add(1)
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		if err := authgrants.WriteIntentRequest(p.delDelegate, intent); err != nil {
			return
		}
		_, _ = authgrants.ReadConfOrDenial(p.delDelegate)
	}()
}

// execResolve is the shared body for approveNext/denyNext. Like Phase
// C's popPending it fast-paths when the chosen pipeline has nothing
// outstanding — but here "outstanding" is PER-PIPELINE, so one busy
// pipeline doesn't force other pipelines' approve ops to burn the
// timeout.
func (r *phaseDRunner) execResolve(p *pipeline, decision error) {
	writes := r.writes[p.idx].Load()
	resolved := r.resolvedPerPipe[p.idx].Load()
	if resolved >= writes {
		select {
		case pend := <-p.pendCh:
			r.setResolved(p.idx, pend.expTime, decision)
			pend.decision <- decision
		default:
		}
		return
	}
	select {
	case pend := <-p.pendCh:
		r.setResolved(p.idx, pend.expTime, decision)
		pend.decision <- decision
	case <-time.After(5 * time.Millisecond):
	}
}

// ---------- Settle + assertions ----------

func (r *phaseDRunner) settle(timeout time.Duration) {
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

func (r *phaseDRunner) checkPaperInv() {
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
				"target stored grant with no resolved principal decision (expTime=%v type=%v cmd=%q)",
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

// ---------- Teardown ----------

func (r *phaseDRunner) teardown() int {
	// Close teardown channel per pipeline so its approver goroutine unblocks.
	for _, p := range r.pipelines {
		close(p.teardownCh)
	}
	// Drain any pending approvals left in the per-pipeline queues.
	for _, p := range r.pipelines {
	drain:
		for {
			select {
			case pend := <-p.pendCh:
				select {
				case pend.decision <- fmt.Errorf("teardown"):
				default:
				}
			default:
				break drain
			}
		}
	}
	// Close delegate side of every pipeline. Principal exits, closes
	// prinConn. Target reads EOF, exits.
	for _, p := range r.pipelines {
		_ = p.delDelegate.Close()
	}

	done := make(chan struct{})
	go func() {
		r.wg.Wait()
		close(done)
	}()
	// 15s teardown ceiling — under `-race`, net.Pipe close + goroutine
	// exit can stretch past 5s on a loaded host, even though the
	// eventual goroutine count returns to baseline.
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		r.t.Errorf("seed=0x%x: teardown timed out", r.seed)
	}
	for _, p := range r.pipelines {
		_ = p.prinTarget.Close()
	}
	return runtime.NumGoroutine() - r.numGoroutinesAtStart
}

// ---------- Trace driver ----------

// run executes `length` ops. Ops are dispatched to `exec` in the main
// goroutine, but exec itself spawns send-goroutines for sendIntent,
// so sendIntents can overlap across pipelines with each other and with
// subsequent approve/deny ops.
func (r *phaseDRunner) run(length int) (violation string, panicked bool) {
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

func (r *phaseDRunner) replay() string {
	var sb []byte
	r.traceMu.Lock()
	defer r.traceMu.Unlock()
	sb = append(sb, fmt.Sprintf("seed=0x%x trace (len=%d):\n", r.seed, len(r.trace))...)
	for i, o := range r.trace {
		sb = append(sb, fmt.Sprintf("  [%d] %s\n", i, o)...)
	}
	return string(sb)
}

// ---------- Tests ----------

// TestPhaseDSmoke is a one-trace sanity test. 2 sendIntents on
// different pipelines, both approved. Expect 2 installs.
func TestPhaseDSmoke(t *testing.T) {
	if os.Getenv("PHASE_D") == "" {
		t.Skip("set PHASE_D=1 to run Phase D")
	}
	defer resetClock()
	setClock(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC))

	r := newPhaseDRunner(t, 0x51de)
	r.exec(dOp{kind: dOpSendIntent, pipelineIdx: 0, user: "alice", pubIdx: 0,
		grantType: authgrants.Command, cmd: "ls", ttl: 5 * time.Minute})
	r.exec(dOp{kind: dOpSendIntent, pipelineIdx: 1, user: "bob", pubIdx: 1,
		grantType: authgrants.Shell, ttl: 5 * time.Minute})
	r.exec(dOp{kind: dOpApproveNext, pipelineIdx: 0})
	r.exec(dOp{kind: dOpApproveNext, pipelineIdx: 1})

	r.settle(500 * time.Millisecond)
	r.installsMu.Lock()
	installCount := len(r.installs)
	r.installsMu.Unlock()
	if installCount != 2 {
		t.Fatalf("expected 2 installs, got %d", installCount)
	}
	r.checkPaperInv()
	if len(r.paperFindings) > 0 {
		t.Fatalf("unexpected paper findings in smoke: %+v", r.paperFindings)
	}
	if leak := r.teardown(); leak > 4 {
		t.Fatalf("goroutine leak in smoke: %d (allow 4 for 4 pipelines)", leak)
	}
}

// TestExplorationPhaseD is the default Phase D sweep: 200 traces × 8
// ops across 4 pipelines sharing one HopServer. Opt-in via PHASE_D=1.
// Pair with `-race` to also assert no data races in agMap/keyStore.
func TestExplorationPhaseD(t *testing.T) {
	if os.Getenv("PHASE_D") == "" {
		t.Skip("set PHASE_D=1 to run Phase D")
	}

	const numTraces = 200
	const traceLen = 8

	var baseSeed uint64 = 0xc0ffeed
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

			r := newPhaseDRunner(t, seed)
			violation, panicked := r.run(traceLen)
			r.settle(200 * time.Millisecond)
			r.checkPaperInv()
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
			if leak > 4 {
				t.Logf("seed=0x%x: leak=%d goroutines at teardown", seed, leak)
			}
		}()
		if i > 0 && i%50 == 0 {
			runtime.GC()
			cur := runtime.NumGoroutine()
			if cur > baselineGoroutines+40 {
				t.Fatalf("goroutine count climbed from %d (start) to %d at trace %d — suspected leak",
					baselineGoroutines, cur, i)
			}
		}
	}

	elapsed := time.Since(start)
	runtime.GC()
	finalGoroutines := runtime.NumGoroutine()
	t.Logf("phase D: %d traces × %d ops in %v, %d pipelines/trace, GOMAXPROCS=%d, goroutines %d→%d, sendIntents=%d installs=%d",
		numTraces, traceLen, elapsed, phaseDNumPipe, runtime.GOMAXPROCS(0),
		baselineGoroutines, finalGoroutines, totalSendIntents, totalInstalls)
	paper.logSummary(t, numTraces, traceLen)
	if finalGoroutines > baselineGoroutines+20 {
		t.Fatalf("goroutine leak suspected: %d → %d (drift=%d)",
			baselineGoroutines, finalGoroutines, finalGoroutines-baselineGoroutines)
	}
}

// TestExplorationPhaseDStress — 2000 × 12 concurrent sweep. Gated on
// PHASE_D=1 + EXPLORE_STRESS=1. At 4 pipelines/trace × 2000 traces
// this is ~10 000 concurrent-pipeline-traces worth of coverage.
// Expected: INV-E stays at 0 at scale — the stronger-than-C claim.
func TestExplorationPhaseDStress(t *testing.T) {
	if os.Getenv("PHASE_D") == "" {
		t.Skip("set PHASE_D=1 to run Phase D")
	}
	if os.Getenv("EXPLORE_STRESS") == "" {
		t.Skip("set EXPLORE_STRESS=1 for the long sweep")
	}

	const numTraces = 2000
	const traceLen = 12
	var baseSeed uint64 = 0xdeadc0ffeed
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

			r := newPhaseDRunner(t, seed)
			violation, panicked := r.run(traceLen)
			r.settle(200 * time.Millisecond)
			r.checkPaperInv()
			paper.record(seed, r.paperFindings)
			totalSendIntents += int(r.nextSeq.Load())
			r.installsMu.Lock()
			totalInstalls += len(r.installs)
			r.installsMu.Unlock()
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
			if cur > baselineGoroutines+40 {
				t.Fatalf("goroutine count climbed from %d (start) to %d at trace %d — suspected leak",
					baselineGoroutines, cur, i)
			}
		}
	}

	elapsed := time.Since(start)
	runtime.GC()
	finalGoroutines := runtime.NumGoroutine()
	t.Logf("phase D stress: %d traces × %d ops in %v, %d pipelines/trace, GOMAXPROCS=%d, goroutines %d→%d, sendIntents=%d installs=%d",
		numTraces, traceLen, elapsed, phaseDNumPipe, runtime.GOMAXPROCS(0),
		baselineGoroutines, finalGoroutines, totalSendIntents, totalInstalls)
	paper.logSummary(t, numTraces, traceLen)
	if finalGoroutines > baselineGoroutines+20 {
		t.Fatalf("goroutine leak suspected: %d → %d (drift=%d)",
			baselineGoroutines, finalGoroutines, finalGoroutines-baselineGoroutines)
	}
}

// TestPhaseDSharedAgMapDrain is the Candidate-2 residue witness at the
// behavior layer. Two principals, one shared target agMap. Principal
// P0 approves a grant for (alice, pubX, "ls"); then P1 (which never
// saw any approval decision) connects a target session and drains for
// (alice, pubX). The drain succeeds — grants carry no principal
// binding, so any session on the same agMap can drain them.
//
// This test documents the design-layer finding; it is NOT a bug in
// Phase D's harness. It is a positive demonstration that S6's
// bearer-key semantics hold under multi-principal shared-agMap setups.
func TestPhaseDSharedAgMapDrain(t *testing.T) {
	if os.Getenv("PHASE_D") == "" {
		t.Skip("set PHASE_D=1 to run Phase D")
	}
	defer resetClock()
	setClock(time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC))

	r := newPhaseDRunner(t, 0xca2)
	// P0: send + approve → one grant lands in shared agMap for alice/pub0.
	r.exec(dOp{kind: dOpSendIntent, pipelineIdx: 0, user: "alice", pubIdx: 0,
		grantType: authgrants.Command, cmd: "ls", ttl: 5 * time.Minute})
	r.exec(dOp{kind: dOpApproveNext, pipelineIdx: 0})
	r.settle(200 * time.Millisecond)

	// Drain via the SHARED HopServer directly — i.e., the drain path
	// a session attached to any principal (or no principal) would take.
	// This models a pipeline P1's target session fetching grants that
	// P0 approved.
	grants, err := r.srv.AuthorizeKeyAuthGrant("alice", r.pubs[0])
	if err != nil {
		t.Fatalf("drain should succeed on a key approved by ANY principal in shared-agMap setup: %v", err)
	}
	if len(grants) != 1 {
		t.Fatalf("expected exactly 1 drained grant, got %d", len(grants))
	}
	// This is the finding: the grant came off the wire tagged
	// authgrants.PrincipalID(NoSession) — no identity of P0 is preserved
	// in the grant, so no later check can distinguish "approved by P0"
	// from "approved by any other principal that happens to share agMap."
	// S6 covers this at the invariant layer; here it is quantified by
	// behavior.
	t.Logf("shared-agMap cross-principal drain succeeded: %d grants, cmd=%q, principal binding ABSENT by design (S6/Candidate-2 residue)",
		len(grants), grants[0].AssociatedData.CommandGrantData.Cmd)

	r.teardown()
}
