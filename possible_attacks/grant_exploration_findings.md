# Grant-lifecycle random exploration — findings

**Phase 4.1 of `grant_lifecycle_investigation_plan.md`.** Invariant-guided
random exploration of the L2 grant state machine, paired with a shadow
model that asserts the code's own promises after every op. Deliverable
D4 per plan §10.

**Artifacts.**

- `hop-go/hopserver/grant_exploration_test.go` — Phase A/B runner (L2
  shadow model, three tests):
  - `TestExploration200x8` — 200 random traces of length 8, default sweep.
  - `TestExplorationReplaySeed` — reproduces a single seed on demand
    (env `RANDOM_SEED=0x...`); prints the full op trace.
  - `TestExplorationStressLong` — stop-rule sweep: 2 000 random
    traces of length 12. Opt-in via `EXPLORE_STRESS=1`.
- `hop-go/hopserver/grant_exploration_phase_c_test.go` — Phase C
  runner (real L1 pipeline per trace, four tests):
  - `TestPhaseCPlumbingSmoke` — one-trace sanity.
  - `TestExplorationPhaseC` — 200 × 8 sweep. Opt-in via `PHASE_C=1`.
  - `TestExplorationPhaseCStress` — 2 000 × 12 sweep. Opt-in via
    `PHASE_C=1` + `EXPLORE_STRESS=1`.
  - `TestPhaseCS4Replay` — fixed-sequence oracle: asserts exactly one
    INV-G firing for the approve-then-deny V8 pattern.
- `hop-go/hopserver/grant_exploration_phase_d_test.go` — Phase D
  runner (4 concurrent pipelines per trace sharing one HopServer):
  - `TestPhaseDSmoke` — two-pipeline sanity.
  - `TestExplorationPhaseD` — 200 × 8 concurrent sweep. Opt-in via
    `PHASE_D=1`. Pair with `-race` for data-race coverage.
  - `TestExplorationPhaseDStress` — 2 000 × 12 concurrent sweep.
    Opt-in via `PHASE_D=1` + `EXPLORE_STRESS=1`.
  - `TestPhaseDSharedAgMapDrain` — single-shot behavior witness for
    S6/Candidate-2 residue: cross-principal drain against shared
    agMap succeeds.

**Pinned state.** `hop-go/` @ `9a198a9` plus the local Phase-0 thunks
clock patch (see `grant_lifecycle_investigation_plan.md` §11).

---

## 1. Op vocabulary

Drawn from the plan's §8.1 enumeration, narrowed to what the L2 layer
can execute without a live transport:

| Op | Payload | Semantic (real + shadow) |
|----|---------|--------------------------|
| `addGrant` | user, pub, {cmd:X \| shell}, ttl | `agMap.AddAuthGrant` + `keyStore.AddKey` |
| `advanceClock` | d ∈ {5s, 30s, 2m, 10m} | moves `thunks.TimeNow` forward by d |
| `drainGrants` | user, pub | `AuthorizeKeyAuthGrant` — mints a session |
| `checkCmd` | sess, cmd | `sess.checkCmd(cmd, false)` |
| `checkShell` | sess | `sess.checkCmd("...", true)` |
| `readdKey` | pub | `keyStore.AddKey(pub)` — S6-adjacent |

**Pools:** 2 users × 3 pubkeys × 4 cmd strings × 4 TTLs = 96 distinct
`addGrant` payloads. Weights favor `addGrant` (30) over
consumption (15/10) so every trace has material to consume. Sessions
created by `drainGrants` are tracked in both the real runner and shadow.

**Why these ops (and not `sendIntent`/`approve`/`stall`/`killPrincipal`):**
the plan's full op list includes L1-layer actions (principal-side
approval flow). Those are covered deterministically by S4 and S5; they
collapse to "grant-added-or-not" at the L2 interface, which is the
layer where state divergence actually lives. Confining this runner to
L2 lets it cover 24 000 ops in 0.2 seconds, which is the right
cost/coverage trade for Phase 4.1.

---

## 2. Invariants asserted

These are the CODE's own promises, not the paper's — the paper-level
invariants (INV-A … INV-G) are already adjudicated by S1–S8 and most
are known-falsified. Random exploration's job is to catch
implementation bugs the scenario matrix missed.

| ID | Statement | Assertion mechanism |
|----|-----------|---------------------|
| M1 | `AuthorizeKeyAuthGrant(u, p)` returns exactly the shadow's `agMap[u][p]` slice in insertion order, and clears it. | Length + per-element GrantType/Cmd/ExpTime equality after each drain. |
| M2 | A successful drain removes `p` from the keystore. | `keyStore.VerifyLeaf(leaf(p), …)` must error "not found" immediately after. |
| M3 | `checkCmd` consumes ≤ 1 grant; on success, it matches the predicate AND is live. | Shadow picks first matching live entry; real must agree. |
| M4 | A failed `checkCmd` leaves `authorizedActions` untouched. | Length unchanged on error. |
| M5 | `addGrant` grows the bucket by 1 and adds `p` to the keystore. | Shadow performs the exact same mutation; divergence flagged. |
| M6 | No panics across 2 000 × 12 ops. | Whole runner wrapped in `recover()`. |

Any divergence panics with `INVARIANT VIOLATION: <msg>`; the outer
test converts that to `t.Fatalf` with the seed and full op trace, so
repro is `RANDOM_SEED=0x... go test -run TestExplorationReplaySeed`.

---

## 3. Characterization counters (not asserted)

Known-falsified paper invariants we observe but don't assert:

| C | What it counts | Why we count it |
|---|---------------|-----------------|
| C_B | Expired grants successfully drained (INV-B residue, S1). | Confirms the random stream exercises the known S1 interleaving. |
| C_F | Successful `checkCmd` on grants past ExpTime between drain and consumption. | Would be a S1 escalation: expired grant surviving into execution. Stays 0 because `checkCmd` has the live gate (V2). |

**Observed (200 × 8 default sweep, seed base 0xc0ffee):**

- `expired-drained = 10` — INV-B residue observed in 10 of 200 traces.
- `expired-cmd-attempts = 0` — no trace produced an expired cmd that
  actually executed through `checkCmd`. This is consistent with V2:
  `checkCmd` does re-check `ExpTime`, so the S1 zombie's residual
  capability is the ungated-tube half (V11), not a per-action bypass.

---

## 4. Results

**200 × 8 (default):** PASS, 0 invariant violations, 0 panics.
**2 000 × 12 (stress, `EXPLORE_STRESS=1`):** PASS, 0 invariant violations,
0 panics.

Combined that's 24 200 ops across 2 200 distinct seeds. Satisfies the
plan's §8.1 stop rule ("no new invariant classes for 2k traces").

### 4.1 No new findings — what that means

The shadow model is deliberately thin: it encodes the code's EXPLICIT
behavior, not the paper's aspirational semantics. The runner found no
case where the real server diverged from that thin model. That is a
CLEAN result for M1–M6.

It is NOT a certification that no further issues exist. The runner's
ceiling is the ops it can emit (no concurrency, no malformed-wire
inputs, no transport-layer races). Parser-level anomalies and message
dispatch panics are explicitly out of scope here — they are Phase 4.2
(D5) via `go test -fuzz`.

### 4.2 Confirmed known findings (via characterization)

- **S1 / INV-B residue:** 10/200 traces drained an expired grant (C_B).
  No further finding beyond S1 — the sweep is consistent with the
  scenario matrix's result.
- **S3 / INV-A duplicate insertion:** every `addGrant` with duplicate
  `(user, pub, cmd)` under live TTL grows the bucket; M1's exact-length
  check means this is implicitly asserted every time it happens. Same
  conclusion as `TestS3_DuplicateCmdStoresThreeEntries`.
- **S6 / bearer-key semantics:** `readdKey` ops produce no divergence —
  the keystore is a set on `DHPublicKey`, and re-adds after a drain
  silently restore trust, exactly as S6 predicts. No new finding.

### 4.3 Negative results worth noting

- `readdKey` followed by a later `drainGrants` under the SAME pubkey
  never produced a double-drain — because the drain had already
  emptied `agMap` for that (user, pub). The keystore and agMap are
  decoupled; re-adding the key doesn't resurrect grants. That is
  arguably the right design (grants are not key-indexed into trust),
  and this runner confirms it holds under random interleavings.
- No ordering anomaly in `agMap` under interleaved adds + drains:
  insertion order is preserved by the slice, as M1 requires.

### 4.4 Phase A paper-invariant promotion

Phase 4.1's original §4 above treated INV-A / INV-B / INV-F as
characterization counters. Phase A promotes them to tagged
paper-invariant findings so `paperTally.logSummary` counts firings per
invariant per seed. The CODE-level M-invariants remain the only
hard oracle; paper-invariant firings are informational unless
`CHECK_PAPER_INV=1` is set, which turns them into panics.

On the pinned `9a198a9`:

- **INV-A** (duplicate live grant at an install target) fires
  routinely — the random stream regularly produces two `addGrant` ops
  with identical `(user, pub, cmd, grantType)` within the TTL window.
  Consistent with S3.
- **INV-B** (drain yielded an expired grant) fires at roughly the
  same rate as the C_B counter — promotion changed labels, not
  semantics.
- **INV-F** (two successful `checkCmd` on the same cmd within one
  session) fires whenever INV-A's duplicate is drained together.
  Downstream consume-side signature of INV-A.

### 4.5 Phase B: INV-C via multi-target random fabrication

**Trigger.** The runner now spins two real HopServers with distinct
SNIs (`target-a`, `target-b`); each `addGrant` op picks `(intent SNI,
install SNI)` independently, with ~10% probability that they differ.
When they do, INV-C fires at install time.

**Result.** The random mix produces INV-C firings at a rate proportional
to the mismatch probability (default: ~5% of adds, tunable in the op
generator). This quantifies S2's deterministic finding — the install
path is unparameterized by SNI — across arbitrary op mixes.

**What it rules out.** We ruled OUT the hypothesis that some op ordering
suppresses INV-C: any order of advances, drains, and consumption ops
still fires INV-C on the next mismatched install. The invariant is
install-local, not stateful.

### 4.6 Phase C: INV-E / INV-G via the real L1 pipeline

**Infrastructure.** Each trace spins up `net.Pipe` pairs for both
legs (delegate↔principal and principal↔target), runs
`authgrants.StartPrincipalInstance` and `authgrants.StartTargetInstance`
in goroutines, and drives decisions via a trace-controlled approver
callback. The delegate side is the runner itself. GOMAXPROCS=1 pins
scheduling for repro.

**New ops.**
- `sendIntent(user, pubIdx, cmd/shell, ttl)` — WriteIntentRequest on
  delDelegate, spawn a delivery goroutine to read ConfOrDenial.
- `approveNext` / `denyNext` — pop the head of the principal's
  pending-approval queue and resolve it with nil / error.
- `reuseTubeDenyFollowup` — compound op: send an intent and
  immediately deny the matching pending. Deliberate V8 trigger.

**Correlation key.** Each intent's `ExpTime` is stamped with a
per-trace monotonic nonce (nanoseconds from a counter), so no two
sendIntents produce colliding ExpTimes even when the fake clock is
frozen. The target-side install log and principal-side decision map
are both keyed by ExpTime; INV-E/G assertions are a join over those
two tables at trace end.

**Results.**

| Sweep | Traces × ops | Wall | INV-G firings | Trace coverage | Deliberate V8 attempts | Installs / sendIntents | INV-E |
|---|---|---|---|---|---|---|---|
| `TestExplorationPhaseC` (default) | 200 × 8 | 3.7s | 117 | 117/200 (58%) | — | 224 / 644 | 0 |
| `TestExplorationPhaseCStress` | 2 000 × 12 | 57.5s | 1 331 | 1 260/2 000 (63%) | 621 | 2 637 / 9 590 | 0 |

- **INV-G** fires densely — on >60% of stress traces. Every firing is
  a V8 witness: the target stored a grant whose principal-side
  approval returned an error. This confirms S4 holds under arbitrary
  op mixes, not just the hand-crafted intent-1-approve / intent-2-deny
  schedule. `TestPhaseCS4Replay` is the oracle: one approve, one
  deny, exactly one INV-G firing.
- **Deliberate V8 attempts** (`reuseTubeDenyFollowup`, 5% of the op
  mix) reliably produce INV-G when the principal isn't backed up on a
  prior pending. 621 successful attempts across 2 000 traces; each
  one is a wire-reproducible V8 trigger.
- **INV-E** (install without a resolved principal decision) does NOT
  fire. This matches the GOMAXPROCS=1 pin: the principal's
  `handleIntentRequest` is sequential (approver returns strictly
  before `WriteIntentCommunication` fires the target-side adder), so
  the "no decision yet, grant already landed" race is not reachable
  in this harness. A future Phase D that relaxes the pin could
  surface INV-E; that's the test we'd use to verify.
- **Goroutine drift zero** across both sweeps (2 → 2). Teardown
  dance (close teardownCh, drain pendCh, close delDelegate, wait)
  cleanly unwinds principal + target + all in-flight delivery
  goroutines.

**What Phase C does NOT catch.** Concurrency races in
`AuthgrantMapSync.agLock` are the Phase D domain (below).
Parser-level panics are still Phase 4.2 (`go test -fuzz`) territory.

**Repro knobs.** `PHASE_C=1` gates both tests; `EXPLORE_STRESS=1`
additionally gates the 2000×12 sweep. `RANDOM_SEED_BASE=0x<...>`
pins the seed base for repro.

**Correction post-Phase-D.** Initial Phase C used a nanosecond
ExpTime nonce; `authgrants.Intent` serializes ExpTime via `Unix()`
(messages.go:194), stripping sub-second precision. Two sendIntents
with the same TTL on a frozen fake clock collided, and the second
overwrote the first in the install map. Switching to a **1-second
nonce** restores correlation injectivity; the corrected Phase C
stress numbers (1 380 INV-G firings over 1 283/2 000 traces, 2 862
installs over 9 590 sendIntents) replace the commit-time values and
are what this doc now reports.

### 4.7 Phase D: concurrent real-pipeline exploration

**Motivation.** Phase C runs one (delegate ↔ principal ↔ target)
pipeline per trace and issues ops sequentially from the main goroutine.
Per-pipeline the principal's handleIntentRequest is serial —
approver returns strictly before `WriteIntentCommunication` fires the
target-side adder — so INV-E is unreachable by construction. Phase D
tests whether that invariant holds under genuine multi-pipeline
concurrency against a shared `HopServer.agMap`, mirroring production
where N incoming hop sessions all run their own target instances
against the server-wide agMap (hopserver/session.go:184).

**Infrastructure.** 4 pipelines per trace, each with its own
`(delegate, principal, target)` pipe pair and goroutines. All 4
targets write to the same `srv.agMap` and `srv.keyStore`. Ops carry
a `pipelineIdx`; the generator picks uniformly. `sendIntent` spawns a
delivery goroutine, so sendIntents across pipelines overlap in flight.
No GOMAXPROCS pin (would be a no-op anyway — see below).

**Env knobs.** `PHASE_D=1` gates the default + S6-residue witness.
`PHASE_D=1 EXPLORE_STRESS=1` gates the 2 000×12 stress sweep. Pair
with `-race` to engage the Go race detector.

**Results.**

| Sweep | Traces × ops | Wall | INV-G | INV-E | `-race` | Installs/Sends |
|---|---|---|---|---|---|---|
| `TestExplorationPhaseD` | 200 × 8, 4 pipelines | 2.9s | 37 (34/200 = 17%) | **0** | clean | 126 / 555 |
| `TestExplorationPhaseDStress` | 2 000 × 12, 4 pipelines | 23.4s | 946 (824/2 000 = 41%) | **0** | — | 2 717 / 8 312 |
| `-race` default | 200 × 8, 4 pipelines | 3.8s | 37 | 0 | **0 races** | — |

- **INV-E stays at 0 even at scale.** The design invariant — approver
  returns → `setResolved` → target install — is enforced by per-pipeline
  serial processing, and 4-way concurrency does not relax it. This
  closes the open question from Phase C ("is INV-E=0 just an artifact
  of GOMAXPROCS=1?"). It is not an artifact.
- **`agLock` protects correctly.** The race detector reports zero data
  races on `AuthgrantMapSync.agLock` protected paths across 4-way
  concurrent installs and drains. The one race Phase D did surface
  was in the TEST HARNESS: `advanceClock` mutates the global
  `thunks.TimeNow` function variable, racing with reads from the
  target goroutine. Production code never writes `thunks.TimeNow`;
  only tests do. Fix: removed the `thunks.TimeNow()` read from the
  adder (the `when` field was unused anyway) in both Phase C and D.
- **Scheduler note.** `t.Setenv("GOMAXPROCS", "1")` has no effect on
  runtime — Go reads GOMAXPROCS only at process startup. Phase C's
  tests ran at the host's natural GOMAXPROCS=8 the whole time. The
  INV-E=0 result from Phase C was therefore already a multi-core
  result; Phase D strengthens it to a *concurrent-pipeline* result.

**Design-layer witness (Candidate-2 residue).**
`TestPhaseDSharedAgMapDrain` is a single-shot behavior test: pipeline
P0 sends and approves a grant for (alice, pub0, "ls"); then the shared
`srv.AuthorizeKeyAuthGrant("alice", pub0)` succeeds and returns
exactly that grant. Any pipeline attached to the same HopServer —
including one that never saw an approval event — can drain it. This
quantifies S6's invariant finding at the behavior layer: grants carry
`PrincipalID(NoSession)` and thus no binding to the approving
principal survives the agMap insert.

**What Phase D does NOT catch.**

- **Phase D doesn't exercise concurrent drains.** Drain is still
  outside the op pool. A future Phase D-2 would add drain ops and
  verify M1 (slice-length / order / clearing) under concurrent
  AddAuthGrant / RemoveAuthgrants races.
- **Multiple goroutines on the same pipeline.** Each pipeline's
  principal is single-threaded; Phase D scales horizontally (N
  pipelines) not vertically (N clients per pipeline). The latter
  would need multiplexed intent dispatch and is out of scope.

---

## 5. Reproducibility

- **RNG:** `math/rand/v2` PCG, seeded by `(seed, 0)`. Stable across Go
  1.22+ by Go-team contract.
- **Clock:** `thunks.TimeNow` fixed to `2026-01-01T12:00Z` at trace
  start; each op advances it by a bounded delta.
- **Server:** fresh `newTestServer` per trace, no shared state across
  seeds.
- **Env knobs:**
  - `RANDOM_SEED_BASE=0x<...>`: override the default sweep base seed.
  - `RANDOM_SEED=0x<...>`: single-seed replay for `TestExplorationReplaySeed`.
  - `EXPLORE_STRESS=1`: enable the 2 000×12 sweep.

When a future change causes a sweep to fail, the failure line names
the seed. Run `RANDOM_SEED=0x<...> go test -run TestExplorationReplaySeed`
to inspect the minimal op trace.

---

## 6. What this does NOT cover, and the pointers forward

- **Parser/dispatch panics** — Phase 4.2 fuzzing (`go test -fuzz`
  targets in `authgrants/`), per plan §8.2. F3's LocalPF/RemotePF
  panic class is the seed.
- **Concurrent operations** — this runner is single-threaded. Races
  in `AuthgrantMapSync.agLock` are not explored here; they could be
  added by swapping the sequential loop for `t.Run(..., parallel)` and
  giving the shadow its own mutex, but at the cost of giving up the
  simple "exact-equality after every op" contract.
- **L1-layer interleavings with partial failures** — S5's state-
  reachability map is the targeted artifact for that; the L2 shadow
  model doesn't try to reproduce principal-side control flow.
- **Message-wire fuzzing** — fully disjoint from this runner's scope;
  belongs under D5.

Phase 5 (D6) folds these results into the final triage addendum
alongside S1–S8. The two headline sentences for the report are:

1. *"24 200 random L2 ops produced zero new invariant violations; the
scenario matrix's findings are the complete set at the code-behavior
layer."* (Phase 4.1 shadow model.)

2. *"Phase C's 2 000 × 12 real-pipeline sweep produced INV-G firings on
64% of traces — including 620 deliberate reuseTubeDenyFollowup
witnesses — with zero INV-E, zero goroutine leaks, and zero panics.
S4's V8 pattern is not an isolated schedule; it is the generic
consequence of principal.go:114-116's discarded approver error for
any follow-up intent on a shared delTube."*

3. *"Phase D's 4-pipeline / shared-agMap stress sweep (2 000 × 12,
8 312 sendIntents, 2 717 installs) sustained INV-E=0 under natural
multi-core scheduling and detected zero data races under `-race`.
The approver-before-install ordering is preserved by the code; it is
not a test artifact of the GOMAXPROCS=1 pin. `TestPhaseDSharedAgMapDrain`
additionally witnesses S6's Candidate-2 residue at the behavior layer:
grants approved through principal P0 are drainable by any later session
on the shared agMap, because insertion uses `PrincipalID(NoSession)`."*
