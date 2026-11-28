package web

import (
	"context"
	"encoding/json"
	"io"
	"net/http/httptest"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/fstest"
	"time"

	"github.com/tuannamm/portscope/internal/docker"
	"github.com/tuannamm/portscope/internal/model"
)

const (
	testToken = "test-token-0123456789"
	testPort  = 48123
	testHost  = "127.0.0.1:48123"
	testOrg   = "http://127.0.0.1:48123"
)

var t0 = time.Date(2026, 11, 27, 21, 3, 11, 481516000, time.FixedZone("ICT", 7*3600))

type sent struct {
	pid int
	sig syscall.Signal
}

// fakeSys is a kill.Signaller that never touches a real process.
type fakeSys struct {
	mu         sync.Mutex
	procs      map[int]model.Holder
	gone       map[int]bool
	eperm      map[int]bool
	ignoreTerm bool
	sent       []sent
}

func newFakeSys(hs ...model.Holder) *fakeSys {
	f := &fakeSys{procs: map[int]model.Holder{}, gone: map[int]bool{}, eperm: map[int]bool{}}
	for _, h := range hs {
		f.procs[h.PID] = h
	}
	return f
}
func (f *fakeSys) Lookup(pid int) model.Holder {
	f.mu.Lock()
	defer f.mu.Unlock()
	h, ok := f.procs[pid]
	if !ok || f.gone[pid] {
		r := "process metadata unavailable: no such process"
		return model.Holder{PID: pid, Start: model.Unknown[time.Time](r), Executable: model.Unknown[string](r)}
	}
	return h
}
func (f *fakeSys) Signal(pid int, s syscall.Signal) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if s == 0 {
		if _, ok := f.procs[pid]; !ok || f.gone[pid] {
			return syscall.ESRCH
		}
		return nil
	}
	f.sent = append(f.sent, sent{pid, s})
	if f.eperm[pid] {
		return syscall.EPERM
	}
	if s == syscall.SIGKILL || !f.ignoreTerm {
		f.gone[pid] = true
	}
	return nil
}
func (f *fakeSys) Exited(pid int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.gone[pid]
}
func (f *fakeSys) Exists(pid int) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	_, ok := f.procs[pid]
	return ok && !f.gone[pid], nil
}
func (f *fakeSys) signals() []sent {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]sent(nil), f.sent...)
}

func holder(pid int, exe string) model.Holder {
	return model.Holder{PID: pid, Name: model.Known("proc"), UID: model.Known(uint32(501)), User: model.Known("alice"),
		Start: model.Known(t0), Executable: model.Known(exe), Argv: model.Known([]string{exe}),
		Cwd: model.Known("/tmp"), App: model.Known(""), Branch: model.Unknown[string]("no repo")}
}

func result(hs ...model.Holder) model.Result {
	var socks []model.Socket
	for i, h := range hs {
		socks = append(socks, model.Socket{Proto: "tcp", Family: "4", Address: "127.0.0.1", Port: 3000 + i, Holders: []model.Holder{h}})
	}
	return model.Result{Sockets: socks}
}

type env struct {
	srv   *Server
	sys   *fakeSys
	scans int
	mu    sync.Mutex
	res   model.Result
	err   error
}

func newEnv(t *testing.T, sys *fakeSys, res model.Result) *env {
	t.Helper()
	e := &env{sys: sys, res: res}
	e.srv = New(Config{
		Token: testToken, Version: "test", Port: testPort, Sys: sys,
		Docker: func(context.Context) docker.Status {
			return docker.Status{Available: true, Socket: "/tmp/fake-docker.sock"}
		},
		Static: fstest.MapFS{"index.html": {Data: []byte("<!doctype html><title>x</title>")}, "app.js": {Data: []byte("export {}")}},
		Scan: func(context.Context) (model.Result, error) {
			e.mu.Lock()
			defer e.mu.Unlock()
			e.scans++
			return e.res, e.err
		},
	})
	return e
}

type req struct {
	method, path string
	headers      map[string]string // "-Name" deletes a default header
	body         string
	chunked      bool
}

func (e *env) do(t *testing.T, r req) *httptest.ResponseRecorder {
	t.Helper()
	if r.method == "" {
		r.method = "GET"
	}
	var body io.Reader
	if r.body != "" {
		body = strings.NewReader(r.body)
	}
	hr := httptest.NewRequest(r.method, r.path, body)
	hr.Host = testHost
	hr.Header.Set("Authorization", "Bearer "+testToken)
	if r.method == "POST" {
		hr.Header.Set("Origin", testOrg)
		hr.Header.Set("Content-Type", "application/json")
	}
	for k, v := range r.headers {
		if strings.HasPrefix(k, "-") {
			hr.Header.Del(k[1:])
			if k == "-Host" {
				hr.Host = ""
			}
		} else if k == "Host" {
			hr.Host = v
		} else {
			hr.Header.Set(k, v)
		}
	}
	if r.chunked {
		hr.ContentLength = -1
	}
	w := httptest.NewRecorder()
	e.srv.ServeHTTP(w, hr)
	// Invariants for every response, whatever the outcome.
	for k := range w.Header() {
		if strings.HasPrefix(strings.ToLower(k), "access-control-") {
			t.Fatalf("%s %s: CORS header %s must never be sent", r.method, r.path, k)
		}
	}
	h := w.Header()
	for k, v := range map[string]string{
		"Content-Security-Policy": contentPolicy, "X-Content-Type-Options": "nosniff",
		"Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY"} {
		if h.Get(k) != v {
			t.Fatalf("%s %s: header %s = %q", r.method, r.path, k, h.Get(k))
		}
	}
	if strings.HasPrefix(r.path, "/api/") && h.Get("Cache-Control") != "no-store" {
		t.Fatalf("%s: Cache-Control = %q", r.path, h.Get("Cache-Control"))
	}
	return w
}

func errCode(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var b struct {
		Error struct{ Code, Message string } `json:"error"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &b); err != nil {
		t.Fatalf("not an error body: %q", w.Body.String())
	}
	if b.Error.Message == "" {
		t.Fatalf("empty message: %q", w.Body.String())
	}
	return b.Error.Code
}

func expect(t *testing.T, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status %d want %d: %s", w.Code, status, w.Body.String())
	}
	if code != "" {
		if got := errCode(t, w); got != code {
			t.Fatalf("code %q want %q", got, code)
		}
	}
}
