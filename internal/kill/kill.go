package kill

import (
	"context"
	"errors"
	"fmt"
	"github.com/tuannamm/portscope/internal/model"
	"github.com/tuannamm/portscope/internal/process"
	"golang.org/x/sys/unix"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Sentinel kinds carried by errors from Check so callers can classify refusals
// without parsing messages. Error text is unchanged from earlier releases.
var (
	ErrProtected       = errors.New("protected process")
	ErrIdentityChanged = errors.New("process identity changed or unavailable")
	ErrNotFound        = errors.New("process not found")
)

// Error is an error with a stable Kind and a human message.
type Error struct {
	Kind error
	Msg  string
}

func (e *Error) Error() string { return e.Msg }
func (e *Error) Unwrap() error { return e.Kind }

// Errorf builds an *Error whose message is fmt.Sprintf(format, args...).
func Errorf(kind error, format string, args ...any) error {
	return &Error{Kind: kind, Msg: fmt.Sprintf(format, args...)}
}

type Signaller interface {
	Lookup(int) model.Holder
	Signal(int, syscall.Signal) error
}
type System struct{}

func (System) Lookup(pid int) model.Holder            { return process.Lookup(pid) }
func (System) Signal(pid int, s syscall.Signal) error { return syscall.Kill(pid, s) }
func (System) Exited(pid int) bool {
	k, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	return err == nil && k != nil && k.Proc.P_stat == 5
}

// Exists distinguishes an absent PID from a metadata permission failure.
func (System) Exists(pid int) (bool, error) {
	// Darwin's empty kern.proc.pid response is reported as EIO by SysctlKinfoProc.
	// Signal 0 sends no signal and distinguishes absence from restricted metadata.
	err := syscall.Kill(pid, 0)
	if errors.Is(err, syscall.ESRCH) {
		return false, nil
	}
	if err == nil || errors.Is(err, syscall.EPERM) {
		return true, nil
	}
	return false, err
}

func protected(path string) bool {
	p := filepath.Clean(path)
	for _, root := range []string{"/System", "/usr/libexec", "/usr/sbin", "/sbin"} {
		if p == root || strings.HasPrefix(p, root+"/") {
			return true
		}
	}
	return false
}
func Check(s Signaller, original model.Holder, allowSystem bool) error {
	if original.PID <= 1 {
		return Errorf(ErrProtected, "refusing PID 1 or lower")
	}
	if original.Start.Reason != "" || original.Start.Value.IsZero() {
		if x, ok := s.(interface{ Exists(int) (bool, error) }); ok {
			if exists, err := x.Exists(original.PID); err == nil && !exists {
				return Errorf(ErrNotFound, "PID %d not found", original.PID)
			}
		}
		return Errorf(ErrIdentityChanged, "original start time unavailable")
	}
	now := s.Lookup(original.PID)
	if now.Start.Reason != "" || now.Start.Value.IsZero() {
		kind := ErrIdentityChanged
		if x, ok := s.(interface{ Exists(int) (bool, error) }); ok {
			if exists, err := x.Exists(original.PID); err == nil && !exists {
				kind = ErrNotFound
			}
		}
		return Errorf(kind, "process disappeared or identity unavailable: %s", now.Start.Reason)
	}
	if !now.Start.Value.Equal(original.Start.Value) {
		return Errorf(ErrIdentityChanged, "PID identity changed")
	}
	if !allowSystem {
		if now.Executable.Reason != "" || !filepath.IsAbs(now.Executable.Value) {
			return Errorf(ErrProtected, "executable unavailable; cannot verify system protection")
		}
		if protected(now.Executable.Value) {
			return Errorf(ErrProtected, "refusing protected system executable; use --allow-system to override")
		}
	}
	return nil
}
func Send(s Signaller, h model.Holder, sig syscall.Signal, allowSystem bool) error {
	if err := Check(s, h, allowSystem); err != nil {
		return err
	}
	return s.Signal(h.PID, sig)
}
func Wait(ctx context.Context, s Signaller, h model.Holder, timeout time.Duration) error {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-deadline.C:
			return errors.New("process still running")
		case <-tick.C:
			if x, ok := s.(interface{ Exited(int) bool }); ok && x.Exited(h.PID) {
				return nil
			}
			n := s.Lookup(h.PID)
			if n.Start.Reason != "" {
				if errors.Is(s.Signal(h.PID, 0), syscall.ESRCH) {
					return nil
				}
				continue
			}
			if !n.Start.Value.Equal(h.Start.Value) {
				return nil
			}
			if errors.Is(s.Signal(h.PID, 0), syscall.ESRCH) {
				return nil
			}
		}
	}
}
