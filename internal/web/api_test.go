package web

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/tuannamm/portscope/internal/classify"
	"github.com/tuannamm/portscope/internal/docker"
	"github.com/tuannamm/portscope/internal/model"
)

func TestMeta(t *testing.T) {
	e := newEnv(t, newFakeSys(), result())
	w := e.do(t, req{path: "/api/v1/meta"})
	expect(t, w, 200, "")
	var m map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if m["version"] != "test" || int(m["server_pid"].(float64)) != os.Getpid() || int(m["uid"].(float64)) != os.Getuid() ||
		m["user"] == "" || m["home"] == "" || m["refresh_min_ms"].(float64) != 1000 || len(m) != 8 {
		t.Fatalf("%v", m)
	}
	ports, ok := m["ephemeral_ports"].(map[string]any)
	expected := classify.EphemeralPorts()
	if !ok || len(ports) != 2 || ports["first"] != float64(expected.First) || ports["last"] != float64(expected.Last) {
		t.Fatalf("ephemeral_ports: %+v", ports)
	}
	if w.Header().Get("Content-Type") != "application/json" {
		t.Fatal(w.Header())
	}
}

func TestSocketsShape(t *testing.T) {
	h := holder(500, "/tmp/x")
	h.Argv = model.Unknown[[]string]("argv unavailable")
	e := newEnv(t, newFakeSys(), model.Result{Sockets: []model.Socket{{Proto: "tcp", Family: "46", Address: "::", Port: 3000, Holders: []model.Holder{h}}}})
	w := e.do(t, req{path: "/api/v1/sockets"})
	expect(t, w, 200, "")
	var r struct {
		ScannedAt  time.Time        `json:"scanned_at"`
		DurationMS *int64           `json:"duration_ms"`
		Warnings   []string         `json:"warnings"`
		Sockets    []map[string]any `json:"sockets"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if r.ScannedAt.IsZero() || r.DurationMS == nil || r.Warnings == nil || len(r.Sockets) != 1 {
		t.Fatalf("%s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), `"argv":{"value":null,"reason":"argv unavailable"}`) {
		t.Fatalf("value convention lost: %s", w.Body.String())
	}
	// Empty results still render arrays, never null.
	e2 := newEnv(t, newFakeSys(), model.Result{})
	if b := e2.do(t, req{path: "/api/v1/sockets"}).Body.String(); !strings.Contains(b, `"warnings":[]`) || !strings.Contains(b, `"sockets":[]`) {
		t.Fatal(b)
	}
}

func TestPorts(t *testing.T) {
	e := newEnv(t, newFakeSys(), result(holder(500, "/tmp/a"), holder(501, "/tmp/b")))
	w := e.do(t, req{path: "/api/v1/ports/3001"})
	expect(t, w, 200, "")
	var r socketsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if len(r.Sockets) != 1 || r.Sockets[0].Port != 3001 || r.Sockets[0].Holders[0].PID != 501 {
		t.Fatalf("%+v", r)
	}
	expect(t, e.do(t, req{path: "/api/v1/ports/4000"}), 404, "not_in_use")
	for _, p := range []string{"0", "65536", "70000", "abc", "-1", "+3001", "03001x", "", "3001/", "99999999999999999999"} {
		expect(t, e.do(t, req{path: "/api/v1/ports/" + p}), 400, "invalid_request")
	}
}

func TestScanFailureIsSafe(t *testing.T) {
	e := newEnv(t, newFakeSys(), result())
	e.err = errors.New("secret /internal/path blew up")
	w := e.do(t, req{path: "/api/v1/sockets"})
	expect(t, w, 500, "internal")
	if strings.Contains(w.Body.String(), "secret") {
		t.Fatalf("leaked detail: %s", w.Body.String())
	}
	e.err = nil // failures are not cached
	expect(t, e.do(t, req{path: "/api/v1/sockets"}), 200, "")
}

func TestUINotBuilt(t *testing.T) {
	for name, fsys := range map[string]fstest.MapFS{"empty": {}, "readme only": {"README.md": {Data: []byte("x")}}} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, newFakeSys(), result())
			e.srv.static = fsys
			for _, p := range []string{"/", "/index.html", "/app.js"} {
				w := e.do(t, req{path: p})
				if w.Code != 503 || !strings.Contains(w.Body.String(), "UI not built") {
					t.Fatalf("%s: %d %q", p, w.Code, w.Body.String())
				}
			}
			expect(t, e.do(t, req{path: "/api/v1/meta"}), 200, "") // API still works
		})
	}
}

func TestEmbeddedStaticPresent(t *testing.T) {
	// The default embedded FS must at least contain the placeholder.
	s := New(Config{Token: "t", Port: 1})
	if _, err := s.static.Open("README.md"); err != nil {
		t.Fatal(err)
	}
}

func TestScanCacheCoalescesAndExpires(t *testing.T) {
	var scans atomic.Int32
	gate := make(chan struct{})
	var now atomic.Int64
	base := time.Now()
	c := &scanCache{ttl: time.Second, now: func() time.Time { return base.Add(time.Duration(now.Load())) },
		scan: func(context.Context) (model.Result, error) { scans.Add(1); <-gate; return model.Result{}, nil }}
	var wg sync.WaitGroup
	for i := 0; i < 25; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := c.get(context.Background()); err != nil {
				t.Error(err)
			}
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(gate)
	wg.Wait()
	if n := scans.Load(); n != 1 {
		t.Fatalf("concurrent requests ran %d scans", n)
	}
	now.Store(int64(900 * time.Millisecond))
	c.get(context.Background())
	if scans.Load() != 1 {
		t.Fatal("cache within 1s must not rescan")
	}
	now.Store(int64(1100 * time.Millisecond))
	c.get(context.Background())
	if scans.Load() != 2 {
		t.Fatal("expired cache must rescan")
	}
}

func TestScanCacheWaiterCancel(t *testing.T) {
	gate := make(chan struct{})
	c := &scanCache{ttl: time.Second, now: time.Now, scan: func(context.Context) (model.Result, error) { <-gate; return model.Result{}, nil }}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := c.get(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	close(gate)
	if _, err := c.get(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestKillInvalidatesCache(t *testing.T) {
	sys := newFakeSys(holder(500, "/tmp/x"))
	e := newEnv(t, sys, result(holder(500, "/tmp/x")))
	e.do(t, req{path: "/api/v1/sockets"})
	e.mu.Lock()
	e.res = result()
	e.mu.Unlock()
	if w := e.do(t, req{path: "/api/v1/sockets"}); !strings.Contains(w.Body.String(), `"pid":500`) {
		t.Fatal("expected cached view")
	}
	postKill(t, e, killBody(500, ``))
	if w := e.do(t, req{path: "/api/v1/sockets"}); strings.Contains(w.Body.String(), `"pid":500`) {
		t.Fatal("stale scan served after kill")
	}
}

func TestMetaDockerIsProbedPerRequest(t *testing.T) {
	e := newEnv(t, newFakeSys(), result())
	var calls int
	status := docker.Status{Available: true, Socket: "/Users/alice/.docker/run/docker.sock"}
	var gotCtx context.Context
	e.srv.cfg.Docker = func(ctx context.Context) docker.Status { calls++; gotCtx = ctx; return status }
	meta := func() map[string]any {
		w := e.do(t, req{path: "/api/v1/meta"})
		expect(t, w, 200, "")
		var m struct{ Docker map[string]any }
		if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		return m.Docker
	}
	d := meta()
	if d["available"] != true || d["socket"] != status.Socket || d["error"] != nil || len(d) != 2 {
		t.Fatalf("available: %v", d)
	}
	// Docker stops while the UI is open: the next request must notice.
	status = docker.Status{Error: "Docker is not reachable"}
	d = meta()
	if d["available"] != false || d["error"] != "Docker is not reachable" || d["socket"] != nil {
		t.Fatalf("unavailable: %v", d)
	}
	// And starts again.
	status = docker.Status{Available: true, Socket: "/x.sock"}
	if d = meta(); d["available"] != true || calls != 3 {
		t.Fatalf("%v calls=%d", d, calls)
	}
	if gotCtx == nil {
		t.Fatal("probe not given the request context")
	}
	// The probe only runs for authorized requests.
	before := calls
	e.do(t, req{path: "/api/v1/meta", headers: map[string]string{"-Authorization": ""}})
	e.do(t, req{path: "/api/v1/meta", headers: map[string]string{"Host": "evil.com"}})
	if calls != before {
		t.Fatal("docker probed for a refused request")
	}
}

func TestSocketsKeepHidden(t *testing.T) {
	r := model.Result{Sockets: []model.Socket{{Proto: "tcp", Port: 5000, Holders: []model.Holder{{PID: 1}}}, {Proto: "udp", Port: 60000, Holders: []model.Holder{{PID: 42, UID: model.Known(uint32(502))}}}}}
	classify.Annotate(r.Sockets, 502, classify.PortRange{First: 49152, Last: 65535})
	e := newEnv(t, newFakeSys(), r)
	w := e.do(t, req{path: "/api/v1/sockets"})
	expect(t, w, 200, "")
	var got socketsResponse
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Sockets) != 2 || got.Sockets[0].HiddenReason != "system" || got.Sockets[1].HiddenReason != "ephemeral_udp" || got.Sockets[0].Holders[0].Category != "system" || got.Sockets[1].Holders[0].Category != "user" {
		t.Fatalf("%s", w.Body.String())
	}
}
