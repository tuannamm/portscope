// Package action holds the kill orchestration shared by the CLI and the web
// server: port resolution, preflight safety checks and signalling.
package action

import (
	"context"
	"errors"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/tuannamm/portscope/internal/kill"
	"github.com/tuannamm/portscope/internal/model"
)

// Typed error kinds. Use errors.Is to classify; messages are for humans.
var (
	ErrNotInUse        = errors.New("port is not in use")
	ErrMultipleHolders = errors.New("multiple holders")
	ErrNotHolder       = errors.New("pid is not a holder of the port")
	ErrPermission      = errors.New("permission denied")

	ErrIdentityChanged = kill.ErrIdentityChanged
	ErrNotFound        = kill.ErrNotFound
	ErrProtected       = kill.ErrProtected
)

// ResolvePort selects the holders of port from a scan result. With pid != 0 only
// that holder is returned; with several holders and neither pid nor allHolders
// it fails. Holders are sorted by PID.
func ResolvePort(r model.Result, port, pid int, allHolders bool) ([]model.Holder, error) {
	byPID := map[int]model.Holder{}
	for _, s := range r.Sockets {
		if s.Port == port {
			for _, h := range s.Holders {
				byPID[h.PID] = h
			}
		}
	}
	if len(byPID) == 0 {
		return nil, kill.Errorf(ErrNotInUse, "port %d is not in use", port)
	}
	if len(byPID) > 1 && pid == 0 && !allHolders {
		return nil, kill.Errorf(ErrMultipleHolders, "multiple holders; select --pid or --all-holders")
	}
	if pid != 0 {
		h, ok := byPID[pid]
		if !ok {
			return nil, kill.Errorf(ErrNotHolder, "PID %d is not a reported holder of port %d", pid, port)
		}
		return []model.Holder{h}, nil
	}
	out := make([]model.Holder, 0, len(byPID))
	for _, h := range byPID {
		out = append(out, h)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out, nil
}

// Refusal is a holder that failed a safety check, with the typed reason.
type Refusal struct {
	Holder model.Holder
	Err    error
}

// DockerWarning is attached when a Docker backend process is a target.
const DockerWarning = "Killing com.docker.backend stops Docker as a whole, not just one container."

// Preflight runs the safety checks on each holder without sending anything.
func Preflight(sys kill.Signaller, holders []model.Holder, allowSystem bool) (ok []model.Holder, refused []Refusal, warnings []string) {
	for _, h := range holders {
		if err := kill.Check(sys, h, allowSystem); err != nil {
			refused = append(refused, Refusal{Holder: h, Err: err})
			continue
		}
		ok = append(ok, h)
		if h.Name.Value == "com.docker.backend" || strings.Contains(h.Executable.Value, "com.docker.backend") {
			warnings = append(warnings, DockerWarning)
		}
	}
	return ok, refused, warnings
}

// Outcome reports what Terminate did. Signalled is false when the signal was
// not sent (Err says why). Exited is meaningful only when Signalled and Err is nil.
type Outcome struct {
	Signalled bool
	Exited    bool
	Err       error
}

func classify(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, syscall.EPERM):
		return kill.Errorf(ErrPermission, "%v", err)
	case errors.Is(err, syscall.ESRCH):
		return kill.Errorf(ErrNotFound, "%v", err)
	}
	return err
}

// Signal rechecks identity and protection, then sends sig without waiting.
func Signal(sys kill.Signaller, h model.Holder, sig syscall.Signal, allowSystem bool) error {
	return classify(kill.Send(sys, h, sig, allowSystem))
}

// Terminate sends sig and waits up to timeout for the process to exit.
func Terminate(ctx context.Context, sys kill.Signaller, h model.Holder, sig syscall.Signal, timeout time.Duration, allowSystem bool) Outcome {
	if err := Signal(sys, h, sig, allowSystem); err != nil {
		return Outcome{Err: err}
	}
	if err := kill.Wait(ctx, sys, h, timeout); err != nil {
		if ctx.Err() != nil {
			return Outcome{Signalled: true, Err: ctx.Err()}
		}
		return Outcome{Signalled: true}
	}
	return Outcome{Signalled: true, Exited: true}
}
