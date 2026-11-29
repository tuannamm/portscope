# PortScope

PortScope is a macOS command-line tool that reports listening TCP and bound UDP ports and their observed processes. It targets macOS 26 on arm64 and requires Go 1.26, Xcode Command Line Tools, and cgo.

```sh
go build -o portscope ./cmd/portscope
./portscope ls
./portscope ls --all
./portscope ls --tcp --mine
./portscope ls --search docker --json
./portscope 3000
./portscope kill 3000 --pid 12345
./portscope kill 3000 --all-holders --timeout 5s
./portscope ui
./portscope free 3000
./portscope install
```

The default command is `ls`; `--udp`, `--tcp`, `--mine`, `--search`, and `--json` filter read commands. A numeric read command reports details for that port and exits nonzero if it is absent. `kill <port>` resolves ports only and refuses when the port is not in use. To target a process directly, use `kill --pid <PID>` with no port. It displays the observed holders, asks for confirmation, sends SIGTERM and waits three seconds by default. Multiple holders require `--pid` or `--all-holders`. `--yes` skips the initial confirmation; `--force` permits SIGKILL after timeout. Protected system executable paths require `--allow-system`; PID 1 and lower are always refused. Docker backend termination stops Docker as a whole. PortScope never invokes sudo.

By default, `ls` hides every system holder row and all holder rows on UDP
sockets in macOS's ephemeral port range. A process is system when its known
executable is under `/System`, `/usr/libexec`, `/usr/sbin` or `/sbin`, its known
UID differs from yours, or its PID is 1 or lower. Missing metadata alone does not
hide your processes. On mixed system/user sockets, only the user rows remain
visible unless the socket is ephemeral UDP. Sockets without visible rows are omitted. The range is read from sysctl, with 49152–65535 as the fallback.

Use `ls --all` to show everything, including with `--tcp`, `--udp`, `--mine` or
`--search`. The summary counts holder rows hidden by default after those filters, with system
rows taking precedence over ephemeral UDP.
`ls --json` also filters by default and includes `hidden.system` and
`hidden.ephemeral_udp` counts; add `--all` for the full inventory. Explicit lookups
such as `portscope 5000` always include hidden ports and show each holder's
category and reason. Kill protection is unchanged. The web API returns all
sockets with visibility annotations so clients can show or hide them.

The scanner combines per-process libproc file descriptors with the system netstat PCB inventory. A `*` in the table (or `reported_only` in JSON) identifies an owner reported by netstat whose holder list may be incomplete. Other owners or metadata can be unavailable due to permissions, process churn, or sandbox restrictions; the output includes visibility notes and field-specific reasons. Records are snapshots and cannot guarantee a complete or atomic view. The netstat process name is never trusted. Branch detection reads `.git/HEAD` directly, including worktrees and detached heads.

Before each signal, PortScope rechecks PID and start time and refuses when identity cannot be established. This reduces PID reuse risk but cannot eliminate the race between the check and the signal. Inspect the displayed holders and warnings carefully, particularly for shared sockets and Docker. Docker backend sockets include container names and published-port details when the Engine is reachable.

Run tests with `go test ./...` and static checks with `go vet ./...`. The integration tests bind loopback ports and inspect process descriptors, so a restricted sandbox may need to be disabled for them.

## Web dashboard

`portscope ui [--port N] [--no-open]` starts a dashboard in the same binary and opens it in your browser. It binds `127.0.0.1` only (there is no option to listen elsewhere), picks a random port unless `--port` is given, prints a URL such as `http://127.0.0.1:52341/#token=...` and stops cleanly on Ctrl+C. The token is random per run and lives in the URL fragment, so it is never sent to the server or logged. The URL is also passed to `open`, so other local users can see it in `ps` for a moment; use `--no-open` and paste the URL yourself if that matters.

Every request is checked for a valid `Host`, `Origin` and `Sec-Fetch-Site`, every `/api/*` call needs the bearer token, and no CORS headers are ever sent. Killing from the web needs the PID and the process start time the page saw, so a reused PID cannot be hit by mistake. The web UI never kills system processes; use `portscope kill --allow-system` for those. The API is documented in [docs/api.md](docs/api.md).

The shared kill logic lives in `internal/action`, and the server in `internal/web` (static files are embedded from `internal/web/static`). To stamp a version: `go build -ldflags "-X main.version=0.4.0" ./cmd/portscope`.

## Free ports

`portscope free [START] [--count N] [--udp] [--json]` prints the nearest free port at or above START (default 3000; `--count` up to 20; TCP unless `--udp`). A port is free only if the scan shows no socket of that protocol on it at any address **and** real binds on `127.0.0.1`, `0.0.0.0`, `[::1]` and the dual-stack wildcard all succeed. Both checks are needed: Go sets `SO_REUSEADDR`, so on macOS a plain bind of `0.0.0.0:P` succeeds while another process holds `127.0.0.1:P` (and the reverse), and the scan cannot see sockets hidden from you. The search examines at most 2000 consecutive ports and never goes past 65535. The result is only true at check time; another process can take the port right after. The web API offers the same search at `GET /api/v1/free`.

## Install, uninstall, version

- `portscope version` (or `--version`) prints the version, `0.4.0` by default; set it with `-ldflags "-X main.version=..."`.
- `portscope install [--prefix DIR] [--yes]` copies the running binary to `~/.local/bin/portscope` (mode 0755, written atomically), records the path, sha256 and version in `~/Library/Application Support/PortScope/install.json`, and tells you how to add the directory to `PATH` if needed. It asks before overwriting and never uses sudo.
- `portscope uninstall [--yes] [--dry-run] [--force]` removes only the binary named in the manifest, the manifest, and the support directory if it is then empty. It refuses when the binary no longer matches the recorded sha256 (`--force` overrides), when a `portscope ui` from that binary is still running, or when the recorded path is not a plain file named `portscope`. Without a manifest (for example after `go install`) it offers to delete the running binary only after you type `yes` (`--yes` is not enough), and refuses Homebrew Cellar, temporary-directory and Go build-cache paths; for Homebrew use `brew uninstall portscope`. `--dry-run` lists exactly what would be removed.
