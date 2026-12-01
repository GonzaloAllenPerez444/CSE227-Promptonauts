# Running the S7 demo

## Prereq
Go 1.24+ (hop-go declares `go 1.24`). If you are on WSL Ubuntu 22.04 and `go version` shows 1.22, install 1.24 to your home dir:

```
curl -sL -o /tmp/go1.24.tgz https://go.dev/dl/go1.24.0.linux-amd64.tar.gz
mkdir -p $HOME/.local && tar -C $HOME/.local -xzf /tmp/go1.24.tgz && mv $HOME/.local/go $HOME/.local/go1.24
```

The `build.sh` shim in this directory puts that install on PATH and runs `go` with a clean env, so you can call `./build.sh build`, `./build.sh run .`, etc.

## Build + run

```
cd s7-demo
./build.sh build -o /tmp/s7-demo ./...
/tmp/s7-demo
```

Then open http://127.0.0.1:8080 in a browser.

## The demo

1. Click **Mint grant** — Principal issues a Shell-type authgrant for user `alice`.
   The Principal pane logs the action; the Target pane shows `agMap.AddAuthGrant`
   accepting the intent; the UI shows a green "ACTIVE" grant card.

2. Click **Simulate delegate connection** — the attacker goroutine runs:
   - drains the grant via `srv.AuthorizeKeyAuthGrant` (shell grant goes into a session)
   - exercises `checkCmd(_, shell=true)` — target emits the **V6** warning
     (shell path matches ANY cmd string)
   - opens a port-forward to the protected `127.0.0.1:9999` admin API —
     target emits the **V11** warning (PF dispatch bypasses `authorizedActions`)
   - fetches `GET /admin` through the tunnel; the flag appears in the
     attacker pane. Admin API log shows the source IP is 127.0.0.1 — the
     request effectively came from the target itself.

3. Click **Reset** to run it again.

## Files

- `main.go` — wiring, embeds `hopserver.HopServer` in-process
- `admin.go` — the protected localhost-only admin API (the "flag")
- `events.go` — SSE event bus for all three panes
- `handlers.go` — HTTP endpoints `/api/grants`, `/api/attacker/start`, `/api/reset`
- `attacker.go` — the scripted exploit goroutine (drain → shell → PF → exfil)
- `templates/dashboard.html` — single-page UI with three panes
- `static/demo.css` — dark theme with terminal-colored log panes

## Recording tips

- The attacker goroutine uses ~700-1400ms pauses between steps; shorten them in
  `attacker.go` if the take drags, or lengthen them for narration room.
- Record in a fixed 1440x900 window so the three panes line up predictably.
- The flag text in `admin.go` can be customized if you want.
