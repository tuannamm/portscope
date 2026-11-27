package action

import (
	"context"
	"errors"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tuannamm/portscope/internal/model"
)

type fake struct {
	h       model.Holder
	sigErr  error
	exited  bool
	signals []syscall.Signal
}

func (f *fake) Lookup(int) model.Holder { return f.h }
func (f *fake) Signal(_ int, s syscall.Signal) error {
	if s == 0 {
		return nil
	}
	f.signals = append(f.signals, s)
	return f.sigErr
}
func (f *fake) Exited(int) bool { return f.exited }

func hold(pid int, exe string) model.Holder {
	return model.Holder{PID: pid, Start: model.Known(time.Unix(100, 0)), Executable: model.Known(exe)}
}

func TestResolvePort(t *testing.T) {
	r := model.Result{Sockets: []model.Socket{
		{Port: 80, Holders: []model.Holder{hold(9, "/a"), hold(5, "/b")}},
		{Port: 80, Holders: []model.Holder{hold(5, "/b")}},
		{Port: 81, Holders: []model.Holder{hold(7, "/c")}},
	}}
	for _, c := range []struct {
		port, pid int
		all       bool
		kind      error
		pids      []int
	}{
		{port: 82, kind: ErrNotInUse},
		{port: 80, kind: ErrMultipleHolders},
		{port: 80, pid: 1, kind: ErrNotHolder},
		{port: 80, all: true, pids: []int{5, 9}},
		{port: 80, pid: 9, pids: []int{9}},
		{port: 81, pids: []int{7}},
	} {
		hs, err := ResolvePort(r, c.port, c.pid, c.all)
		if c.kind != nil {
			if !errors.Is(err, c.kind) {
				t.Fatalf("%+v: %v", c, err)
			}
			continue
		}
		if err != nil || len(hs) != len(c.pids) {
			t.Fatalf("%+v: %v %v", c, hs, err)
		}
		for i, h := range hs {
			if h.PID != c.pids[i] {
				t.Fatalf("%+v: %v", c, hs)
			}
		}
	}
	if _, err := ResolvePort(r, 82, 0, false); err.Error() != "port 82 is not in use" {
		t.Fatal(err)
	}
}

func TestPreflightKinds(t *testing.T) {
	f := &fake{h: hold(10, "/tmp/x")}
	ok, ref, w := Preflight(f, []model.Holder{hold(10, "/tmp/x")}, false)
	if len(ok) != 1 || len(ref) != 0 || len(w) != 0 {
		t.Fatal(ok, ref, w)
	}
	for name, c := range map[string]struct {
		orig, now model.Holder
		allow     bool
		kind      error
	}{
		"pid 1":     {orig: hold(1, "/x"), now: hold(1, "/x"), kind: ErrProtected},
		"system":    {orig: hold(10, "/usr/sbin/x"), now: hold(10, "/usr/sbin/x"), kind: ErrProtected},
		"reused":    {orig: hold(10, "/tmp/x"), now: func() model.Holder { h := hold(10, "/tmp/x"); h.Start = model.Known(time.Unix(200, 0)); return h }(), kind: ErrIdentityChanged},
		"no exe":    {orig: hold(10, "/tmp/x"), now: func() model.Holder { h := hold(10, ""); h.Executable = model.Unknown[string]("denied"); return h }(), kind: ErrProtected},
		"no start":  {orig: func() model.Holder { h := hold(10, "/x"); h.Start = model.Unknown[time.Time]("gone"); return h }(), now: hold(10, "/x"), kind: ErrIdentityChanged},
		"gone then": {orig: hold(10, "/x"), now: func() model.Holder { h := hold(10, "/x"); h.Start = model.Unknown[time.Time]("gone"); return h }(), kind: ErrIdentityChanged},
	} {
		t.Run(name, func(t *testing.T) {
			_, ref, _ := Preflight(&fake{h: c.now}, []model.Holder{c.orig}, c.allow)
			if len(ref) != 1 || !errors.Is(ref[0].Err, c.kind) {
				t.Fatalf("%v", ref)
			}
		})
	}
	// allowSystem lifts the path protection but never PID <= 1.
	ok, _, _ = Preflight(&fake{h: hold(10, "/usr/sbin/x")}, []model.Holder{hold(10, "/usr/sbin/x")}, true)
	if len(ok) != 1 {
		t.Fatal("allowSystem ignored")
	}
	_, ref, _ = Preflight(&fake{h: hold(1, "/sbin/launchd")}, []model.Holder{hold(1, "/sbin/launchd")}, true)
	if len(ref) != 1 {
		t.Fatal("PID 1 allowed")
	}
	_, _, w = Preflight(&fake{h: hold(10, "/Applications/Docker.app/x/com.docker.backend")}, []model.Holder{hold(10, "/Applications/Docker.app/x/com.docker.backend")}, false)
	if len(w) != 1 || !strings.Contains(w[0], "Docker") {
		t.Fatal(w)
	}
}

func TestTerminate(t *testing.T) {
	h := hold(10, "/tmp/x")
	f := &fake{h: h, exited: true}
	if o := Terminate(context.Background(), f, h, syscall.SIGTERM, time.Second, false); !o.Signalled || !o.Exited || o.Err != nil {
		t.Fatalf("%+v", o)
	}
	f = &fake{h: h}
	if o := Terminate(context.Background(), f, h, syscall.SIGTERM, 150*time.Millisecond, false); !o.Signalled || o.Exited || o.Err != nil {
		t.Fatalf("%+v", o)
	}
	f = &fake{h: h, sigErr: syscall.EPERM}
	if o := Terminate(context.Background(), f, h, syscall.SIGTERM, time.Second, false); o.Signalled || !errors.Is(o.Err, ErrPermission) || o.Err.Error() != "operation not permitted" {
		t.Fatalf("%+v", o)
	}
	f = &fake{h: h, sigErr: syscall.ESRCH}
	if o := Terminate(context.Background(), f, h, syscall.SIGTERM, time.Second, false); !errors.Is(o.Err, ErrNotFound) {
		t.Fatalf("%+v", o)
	}
	f = &fake{h: hold(10, "/usr/sbin/x")}
	if o := Terminate(context.Background(), f, f.h, syscall.SIGTERM, time.Second, false); o.Signalled || !errors.Is(o.Err, ErrProtected) || len(f.signals) != 0 {
		t.Fatalf("%+v", o)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	f = &fake{h: h}
	if o := Terminate(ctx, f, h, syscall.SIGTERM, time.Second, false); !o.Signalled || o.Err == nil {
		t.Fatalf("%+v", o)
	}
}
