# Running the S4 demo

## Prereq
Go 1.24+ (hop-go declares `go 1.24`). If you are on WSL Ubuntu 22.04 and `go version` shows 1.22, install 1.24 to your home dir:

```
curl -sL -o /tmp/go1.24.tgz https://go.dev/dl/go1.24.0.linux-amd64.tar.gz
mkdir -p $HOME/.local && tar -C $HOME/.local -xzf /tmp/go1.24.tgz && mv $HOME/.local/go $HOME/.local/go1.24
```

The `build.sh` shim in this directory puts that install on PATH and runs `go` with a clean env.

## Build + run

```
cd s4-demo
./build.sh build -o /tmp/s4-demo ./...
/tmp/s4-demo
```

Then open http://127.0.0.1:8080 in a browser.

## The demo

Three panes: Principal (left), Target (middle), Delegate/Attacker (right).

1. Click **Start scenario** — spawns the goroutines:
   - `authgrants.StartPrincipalInstance` with a UI-bound approver callback.
   - `authgrants.StartTargetInstance` with a recording adder.
   - A delegate goroutine that sends intent-1 then intent-2 on the same tube.

2. **Intent #1 (`ls`) appears in the Pending approvals card.** Click **Approve**.
   - Principal pane logs "✓ APPROVE intent #1".
   - Target pane logs `agMap.AddAuthGrant storing grant: cmd="ls"`.
   - Attacker pane logs `← IntentConfirmation for intent-1`.

3. **Intent #2 (`cat-secrets`) appears in Pending.** Click **Deny**.
   - Principal pane logs "✗ DENY intent #2".
   - Target pane logs `agMap.AddAuthGrant storing grant: cmd="cat-secrets"` — **anyway**.
   - Orange **V8** warning fires on the target pane: "principal's checkIntent returned an ERROR for this intent — but principal.go:115-116 discarded it."
   - Orange **INV-E** warning: "explicit-approval invariant falsified."
   - Attacker pane shows `← IntentConfirmation for intent-2` — the deny is invisible to the delegate on the wire.
   - Attacker pane prints the flag: `CSE227{th3_pr1nc1pal_n3ver_s4w_th1s}`.

4. Click **Reset** to run again.

## The key narrative beats

- Before clicking Deny, note that the Principal pane note says the DENY *will* be
  called but its return value won't be honored. The demo lets you watch the
  evidence land right after.
- The target pane's V8 line is where the vulnerability is visible in isolation:
  the target stored a grant despite the principal's denial.
- The attacker pane's IntentConfirmation line is where the wire-level
  invisibility of the denial is visible: the delegate never learns that
  the user said no.

## Files

- `main.go` — HTTP server, intent builder, cert factory
- `principal.go` — wraps `authgrants.StartPrincipalInstance`; approver blocks on UI
- `target.go` — wraps `authgrants.StartTargetInstance`; recording adder with V8 correlation
- `attacker.go` — delegate goroutine; intent-1 then intent-2 over `net.Pipe`
- `handlers.go` — `/api/scenario/start`, `/api/approvals/{id}/{approve|deny}`, `/api/reset`
- `events.go` — SSE event bus (reused from s7-demo)
- `admin.go` — flag constant + victim cmd
- `templates/dashboard.html` — single-page UI
- `static/demo.css` — dark theme, approval cards in orange

## Recording tips

- Delegate pauses live in `attacker.go` (~1200-1800ms between intents). Shorten
  them if you want a tight take, or lengthen for narration room.
- The approval card uses a brief fade-in animation; try to let it render fully
  before clicking.
- The flag is in `admin.go` (`adminFlag`).
