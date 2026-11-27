# PortScope

PortScope is a macOS command-line tool that reports listening TCP and bound UDP ports and their observed processes. It targets macOS 26 on arm64 and requires Go 1.26, Xcode Command Line Tools, and cgo.

```sh
go build -o portscope ./cmd/portscope
./portscope ls
./portscope ls --tcp --mine
./portscope ls --search docker --json
./portscope 3000
./portscope kill 3000 --pid 12345
./portscope kill 3000 --all-holders --timeout 5s
./portscope ui
```

The default command is `ls`; `--udp`, `--tcp`, `--mine`, `--search`, and `--json` filter read commands. A numeric read command reports details for that port and exits nonzero if it is absent. `kill <port>` resolves ports only and refuses when the port is not in use. To target a process directly, use `kill --pid <PID>` with no port. It displays the observed holders, asks for confirmation, sends SIGTERM and waits three seconds by default. Multiple holders require `--pid` or `--all-holders`. `--yes` skips the initial confirmation; `--force` permits SIGKILL after timeout. Protected system executable paths require `--allow-system`; PID 1 and lower are always refused. Docker backend termination stops Docker as a whole. PortScope never invokes sudo.

The scanner combines per-process libproc file descriptors with the system netstat PCB inventory. A `*` in the table (or `reported_only` in JSON) identifies an owner reported by netstat whose holder list may be incomplete. Other owners or metadata can be unavailable due to permissions, process churn, or sandbox restrictions; the output includes visibility notes and field-specific reasons. Records are snapshots and cannot guarantee a complete or atomic view. The netstat process name is never trusted. Branch detection reads `.git/HEAD` directly, including worktrees and detached heads.

Before each signal, PortScope rechecks PID and start time and refuses when identity cannot be established. This reduces PID reuse risk but cannot eliminate the race between the check and the signal. Inspect the displayed holders and warnings carefully, particularly for shared sockets and Docker. No container mapping is attempted.

Run tests with `go test ./...` and static checks with `go vet ./...`. The integration tests bind loopback ports and inspect process descriptors, so a restricted sandbox may need to be disabled for them.

## Web dashboard

`portscope ui [--port N] [--no-open]` starts a dashboard in the same binary and opens it in your browser. It binds `127.0.0.1` only (there is no option to listen elsewhere), picks a random port unless `--port` is given, prints a URL such as `http://127.0.0.1:52341/#token=...` and stops cleanly on Ctrl+C. The token is random per run and lives in the URL fragment, so it is never sent to the server or logged. The URL is also passed to `open`, so other local users can see it in `ps` for a moment; use `--no-open` and paste the URL yourself if that matters.

Every request is checked for a valid `Host`, `Origin` and `Sec-Fetch-Site`, every `/api/*` call needs the bearer token, and no CORS headers are ever sent. Killing from the web needs the PID and the process start time the page saw, so a reused PID cannot be hit by mistake. The web UI never kills system processes; use `portscope kill --allow-system` for those. The API is documented in [docs/api.md](docs/api.md).

The shared kill logic lives in `internal/action`, and the server in `internal/web` (static files are embedded from `internal/web/static`). To stamp a version: `go build -ldflags "-X main.version=0.2.0" ./cmd/portscope`.
