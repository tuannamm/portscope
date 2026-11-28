package web

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tuannamm/portscope/internal/model"
)

func freeEnv(t *testing.T, busyScan []int, unbindable map[int]bool) *env {
	t.Helper()
	var r model.Result
	for _, p := range busyScan {
		r.Sockets = append(r.Sockets, model.Socket{Proto: "tcp", Family: "4", Address: "127.0.0.1", Port: p, Holders: []model.Holder{holder(1000+p, "/tmp/x")}})
	}
	e := newEnv(t, newFakeSys(), r)
	e.srv.cfg.Bind = func(proto string, p int) bool { return !unbindable[p] }
	return e
}

func freeResp(t *testing.T, w *httptest.ResponseRecorder) (r struct {
	Proto   string `json:"proto"`
	Start   int    `json:"start"`
	Ports   []int  `json:"ports"`
	Checked int    `json:"checked"`
	Note    string `json:"note"`
}) {
	t.Helper()
	if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil {
		t.Fatal(err, w.Body.String())
	}
	return r
}

func TestFreeEndpoint(t *testing.T) {
	e := freeEnv(t, []int{3000}, map[int]bool{3001: true}) // 3000 in scan, 3001 only fails bind
	w := e.do(t, req{path: "/api/v1/free"})
	expect(t, w, 200, "")
	r := freeResp(t, w)
	if r.Proto != "tcp" || r.Start != 3000 || len(r.Ports) != 1 || r.Ports[0] != 3002 || r.Checked != 3 || r.Note == "" {
		t.Fatalf("%+v", r)
	}
	r = freeResp(t, e.do(t, req{path: "/api/v1/free?start=3000&count=3&proto=tcp"}))
	if len(r.Ports) != 3 || r.Ports[0] != 3002 {
		t.Fatalf("%+v", r)
	}
	// UDP ignores TCP sockets in the scan.
	r = freeResp(t, e.do(t, req{path: "/api/v1/free?proto=udp"}))
	if r.Proto != "udp" || r.Ports[0] != 3000 {
		t.Fatalf("%+v", r)
	}
}

func TestFreeBadParams(t *testing.T) {
	e := freeEnv(t, nil, nil)
	for _, q := range []string{"start=0", "start=65536", "start=-1", "start=abc", "start=", "start=3000&start=3001", "start=%2B3000", "start=3e3",
		"start=99999999999999999999", "count=0", "count=21", "count=-1", "count=x", "count=1&count=2", "proto=sctp", "proto=TCP", "proto=", "proto=tcp&proto=udp",
		"foo=bar", "start=3000&extra=1", "token=" + testToken} {
		expect(t, e.do(t, req{path: "/api/v1/free?" + q}), 400, "invalid_request")
	}
	expect(t, e.do(t, req{path: "/api/v1/free?start=65535&count=1"}), 200, "")
}

func TestFreeNoneFree(t *testing.T) {
	e := freeEnv(t, nil, nil)
	e.srv.cfg.Bind = func(_ string, p int) bool { return p == 65535 }
	w := e.do(t, req{path: "/api/v1/free?start=65534&count=3"})
	expect(t, w, 404, "none_free")
	var b struct {
		Ports   []int `json:"ports"`
		Checked int   `json:"checked"`
	}
	json.Unmarshal(w.Body.Bytes(), &b)
	if len(b.Ports) != 1 || b.Ports[0] != 65535 || b.Checked != 2 {
		t.Fatalf("%s", w.Body.String())
	}
	// No ports found: ports is [] not null.
	e.srv.cfg.Bind = func(string, int) bool { return false }
	w = e.do(t, req{path: "/api/v1/free?start=65535"})
	expect(t, w, 404, "none_free")
	if !strings.Contains(w.Body.String(), `"ports":[]`) {
		t.Fatal(w.Body.String())
	}
}

func TestFreeKeepsSecurityLayers(t *testing.T) {
	e := freeEnv(t, nil, nil)
	p := "/api/v1/free"
	expect(t, e.do(t, req{path: p, headers: map[string]string{"-Authorization": ""}}), 401, "unauthorized")
	expect(t, e.do(t, req{path: p, headers: map[string]string{"Authorization": "Bearer nope"}}), 401, "unauthorized")
	expect(t, e.do(t, req{path: p, headers: map[string]string{"Host": "evil.com"}}), 403, "forbidden")
	expect(t, e.do(t, req{path: p, headers: map[string]string{"Origin": "http://evil.com"}}), 403, "forbidden")
	expect(t, e.do(t, req{path: p, headers: map[string]string{"Sec-Fetch-Site": "cross-site"}}), 403, "forbidden")
	for _, m := range []string{"POST", "PUT", "DELETE", "OPTIONS", "HEAD"} {
		w := e.do(t, req{method: m, path: p, headers: map[string]string{"Origin": testOrg}})
		if m == "POST" {
			w = e.do(t, req{method: m, path: p})
		}
		expect(t, w, 405, "method_not_allowed")
		if w.Header().Get("Allow") != "GET" {
			t.Fatal(w.Header())
		}
	}
	// The bind probe must not run for refused requests.
	called := false
	e.srv.cfg.Bind = func(string, int) bool { called = true; return true }
	e.do(t, req{path: p, headers: map[string]string{"-Authorization": ""}})
	e.do(t, req{path: p, headers: map[string]string{"Host": "evil.com"}})
	e.do(t, req{path: p + "?start=0"})
	if called {
		t.Fatal("bind attempted for a refused request")
	}
}
