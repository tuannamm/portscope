package web

import (
	"encoding/json"
	"fmt"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tuannamm/portscope/internal/action"
)

func killBody(pid int, extra string) string {
	return fmt.Sprintf(`{"pid":%d,"start":%q%s}`, pid, t0.Format(timeFmt), extra)
}

func postKill(t *testing.T, e *env, body string) (code int, resp killResponse, ec string) {
	t.Helper()
	w := e.do(t, req{method: "POST", path: "/api/v1/kill", body: body})
	if w.Code == 200 {
		if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		return 200, resp, ""
	}
	return w.Code, resp, errCode(t, w)
}

func TestKillFlow(t *testing.T) {
	const (
		child  = 500
		sysPID = 501
		other  = 502
		docker = 503
		epermP = 504
	)
	setup := func() (*env, *fakeSys) {
		sys := newFakeSys(holder(child, "/tmp/server"), holder(sysPID, "/System/Library/CoreServices/ControlCenter.app/Contents/MacOS/ControlCenter"),
			holder(other, "/tmp/other"), holder(docker, "/Applications/Docker.app/Contents/MacOS/com.docker.backend"), holder(epermP, "/tmp/rootowned"))
		sys.eperm[epermP] = true
		e := newEnv(t, sys, result(holder(child, "/tmp/server"), holder(other, "/tmp/other"), holder(sysPID, "/System/Library/CoreServices/ControlCenter.app/Contents/MacOS/ControlCenter"),
			holder(docker, "/Applications/Docker.app/Contents/MacOS/com.docker.backend"), holder(epermP, "/tmp/rootowned")))
		return e, sys
	}
	badStart := func(pid int) string {
		return fmt.Sprintf(`{"pid":%d,"start":%q}`, pid, t0.Add(time.Second).Format(timeFmt))
	}

	cases := []struct {
		name    string
		body    string
		status  int
		code    string
		outcome string
		signals []syscall.Signal
		prep    func(*fakeSys)
		check   func(*testing.T, killResponse)
	}{
		{name: "dry run sends nothing", body: killBody(child, `,"dry_run":true`), status: 200, outcome: "would_signal",
			check: func(t *testing.T, r killResponse) {
				if !r.DryRun || r.Signal != "TERM" || r.Warnings == nil || r.Message == "" {
					t.Fatalf("%+v", r)
				}
			}},
		{name: "dry run with port", body: killBody(child, `,"port":3000,"dry_run":true`), status: 200, outcome: "would_signal"},
		{name: "start mismatch", body: badStart(child), status: 409, code: "identity_mismatch"},
		{name: "start mismatch dry run", body: strings.TrimSuffix(badStart(child), "}") + `,"dry_run":true}`, status: 409, code: "identity_mismatch"},
		{name: "start equal in other zone", body: fmt.Sprintf(`{"pid":%d,"start":%q,"dry_run":true}`, child, t0.UTC().Format(timeFmt)), status: 200, outcome: "would_signal"},
		{name: "not holder of port", body: killBody(child, `,"port":3001`), status: 409, code: "not_holder"},
		{name: "port not in use", body: killBody(child, `,"port":9999`), status: 409, code: "not_holder"},
		{name: "system process", body: killBody(sysPID, ``), status: 422, code: "protected"},
		{name: "system process dry run", body: killBody(sysPID, `,"dry_run":true`), status: 422, code: "protected"},
		{name: "system process via port", body: killBody(sysPID, `,"port":3002`), status: 422, code: "protected"},
		{name: "pid 1", body: killBody(1, ``), status: 422, code: "protected", prep: func(s *fakeSys) { s.procs[1] = holder(1, "/sbin/launchd") }},
		{name: "unknown executable is protected", body: killBody(child, ``), status: 422, code: "protected",
			prep: func(s *fakeSys) {
				h := s.procs[child]
				h.Executable.Reason = "executable unavailable: denied"
				s.procs[child] = h
			}},
		{name: "pid does not exist", body: killBody(77777, ``), status: 404, code: "not_found"},
		{name: "eperm", body: killBody(epermP, ``), status: 403, code: "permission_denied", signals: []syscall.Signal{syscall.SIGTERM}},
		{name: "term exits", body: killBody(child, `,"port":3000`), status: 200, outcome: "exited", signals: []syscall.Signal{syscall.SIGTERM},
			check: func(t *testing.T, r killResponse) {
				if r.Signal != "TERM" || r.DryRun || !strings.Contains(r.Message, "exited") {
					t.Fatalf("%+v", r)
				}
			}},
		{name: "term without port", body: killBody(child, ``), status: 200, outcome: "exited", signals: []syscall.Signal{syscall.SIGTERM}},
		{name: "term ignored", body: killBody(child, `,"timeout_ms":150`), status: 200, outcome: "still_running", signals: []syscall.Signal{syscall.SIGTERM},
			prep: func(s *fakeSys) { s.ignoreTerm = true }},
		{name: "kill exits", body: killBody(child, `,"signal":"KILL"`), status: 200, outcome: "exited", signals: []syscall.Signal{syscall.SIGKILL},
			prep: func(s *fakeSys) { s.ignoreTerm = true }},
		{name: "docker warns", body: killBody(docker, `,"dry_run":true`), status: 200, outcome: "would_signal",
			check: func(t *testing.T, r killResponse) {
				if len(r.Warnings) != 1 || r.Warnings[0] != action.DockerWarning {
					t.Fatalf("%v", r.Warnings)
				}
			}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, sys := setup()
			if c.prep != nil {
				c.prep(sys)
			}
			status, resp, code := postKill(t, e, c.body)
			if status != c.status || code != c.code {
				t.Fatalf("got %d %q want %d %q", status, code, c.status, c.code)
			}
			if c.outcome != "" && resp.Outcome != c.outcome {
				t.Fatalf("outcome %q want %q", resp.Outcome, c.outcome)
			}
			var got []syscall.Signal
			for _, s := range sys.signals() {
				got = append(got, s.sig)
			}
			if len(got) != len(c.signals) {
				t.Fatalf("signals %v want %v", got, c.signals)
			}
			for i := range got {
				if got[i] != c.signals[i] {
					t.Fatalf("signals %v want %v", got, c.signals)
				}
			}
			if c.check != nil {
				c.check(t, resp)
			}
		})
	}
}

// TERM that is ignored, then the UI escalates with KILL.
func TestKillEscalation(t *testing.T) {
	sys := newFakeSys(holder(500, "/tmp/stubborn"))
	sys.ignoreTerm = true
	e := newEnv(t, sys, result(holder(500, "/tmp/stubborn")))
	_, r, _ := postKill(t, e, killBody(500, `,"port":3000,"timeout_ms":150`))
	if r.Outcome != "still_running" {
		t.Fatalf("%+v", r)
	}
	_, r, _ = postKill(t, e, killBody(500, `,"port":3000,"signal":"KILL"`))
	if r.Outcome != "exited" || r.Signal != "KILL" {
		t.Fatalf("%+v", r)
	}
	s := sys.signals()
	if len(s) != 2 || s[0].sig != syscall.SIGTERM || s[1].sig != syscall.SIGKILL {
		t.Fatalf("%v", s)
	}
}

func TestKillRequestValidation(t *testing.T) {
	sys := newFakeSys(holder(500, "/tmp/x"))
	e := newEnv(t, sys, result(holder(500, "/tmp/x")))
	st := t0.Format(timeFmt)
	for name, body := range map[string]string{
		"no pid":           `{"start":"` + st + `"}`,
		"pid zero":         `{"pid":0,"start":"` + st + `"}`,
		"pid negative":     `{"pid":-5,"start":"` + st + `"}`,
		"no start":         `{"pid":500}`,
		"bad start":        `{"pid":500,"start":"yesterday"}`,
		"port zero":        killBody(500, `,"port":0`),
		"port too big":     killBody(500, `,"port":65536`),
		"bad signal":       killBody(500, `,"signal":"HUP"`),
		"lowercase signal": killBody(500, `,"signal":"term"`),
		"timeout zero":     killBody(500, `,"timeout_ms":0`),
		"timeout negative": killBody(500, `,"timeout_ms":-1`),
		"timeout too big":  killBody(500, `,"timeout_ms":10001`),
		"allow_system":     killBody(500, `,"allow_system":true`),
		"float pid":        `{"pid":500.5,"start":"` + st + `"}`,
	} {
		t.Run(name, func(t *testing.T) {
			status, _, code := postKill(t, e, body)
			if status != 400 || code != "invalid_request" {
				t.Fatalf("%d %s", status, code)
			}
		})
	}
	if len(sys.signals()) != 0 {
		t.Fatal("signalled on invalid request")
	}
	// Max timeout is accepted.
	if status, _, _ := postKill(t, e, killBody(500, `,"timeout_ms":10000,"dry_run":true`)); status != 200 {
		t.Fatal(status)
	}
}

func TestKillScanFailure(t *testing.T) {
	e := newEnv(t, newFakeSys(holder(500, "/tmp/x")), result())
	e.err = fmt.Errorf("boom")
	status, _, code := postKill(t, e, killBody(500, `,"port":3000`))
	if status != 500 || code != "internal" {
		t.Fatalf("%d %s", status, code)
	}
}

// Kill with a port rescans rather than trusting the cached view.
func TestKillRescansForPort(t *testing.T) {
	sys := newFakeSys(holder(500, "/tmp/x"))
	e := newEnv(t, sys, result(holder(500, "/tmp/x")))
	e.do(t, req{path: "/api/v1/sockets"}) // prime cache: pid 500 holds 3000
	e.mu.Lock()
	e.res = result() // now the port is free
	e.mu.Unlock()
	status, _, code := postKill(t, e, killBody(500, `,"port":3000`))
	if status != 409 || code != "not_holder" || len(sys.signals()) != 0 {
		t.Fatalf("%d %s %v", status, code, sys.signals())
	}
}
