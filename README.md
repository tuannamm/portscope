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
```

The default command is `ls`; `--udp`, `--tcp`, `--mine`, `--search`, and `--json` filter read commands. A numeric read command reports details for that port and exits nonzero if it is absent. `ui` is reserved for a future release. `kill <port>` resolves ports only and refuses when the port is not in use. To target a process directly, use `kill --pid <PID>` with no port. It displays the observed holders, asks for confirmation, sends SIGTERM and waits three seconds by default. Multiple holders require `--pid` or `--all-holders`. `--yes` skips the initial confirmation; `--force` permits SIGKILL after timeout. Protected system executable paths require `--allow-system`; PID 1 and lower are always refused. Docker backend termination stops Docker as a whole. PortScope never invokes sudo.

The scanner combines per-process libproc file descriptors with the system netstat PCB inventory. A `*` in the table (or `reported_only` in JSON) identifies an owner reported by netstat whose holder list may be incomplete. Other owners or metadata can be unavailable due to permissions, process churn, or sandbox restrictions; the output includes visibility notes and field-specific reasons. Records are snapshots and cannot guarantee a complete or atomic view. The netstat process name is never trusted. Branch detection reads `.git/HEAD` directly, including worktrees and detached heads.

Before each signal, PortScope rechecks PID and start time and refuses when identity cannot be established. This reduces PID reuse risk but cannot eliminate the race between the check and the signal. Inspect the displayed holders and warnings carefully, particularly for shared sockets and Docker. No container mapping is attempted.

Run tests with `go test ./...` and static checks with `go vet ./...`. The integration tests bind loopback ports and inspect process descriptors, so a restricted sandbox may need to be disabled for them.
