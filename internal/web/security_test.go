package web

import (
	"strings"
	"testing"
)

func TestAuth(t *testing.T) {
	e := newEnv(t, newFakeSys(), result())
	for name, h := range map[string]map[string]string{
		"missing":     {"-Authorization": ""},
		"wrong":       {"Authorization": "Bearer nope"},
		"prefix only": {"Authorization": "Bearer "},
		"truncated":   {"Authorization": "Bearer " + testToken[:5]},
		"longer":      {"Authorization": "Bearer " + testToken + "x"},
		"basic":       {"Authorization": "Basic " + testToken},
		"bare token":  {"Authorization": testToken},
	} {
		t.Run(name, func(t *testing.T) {
			for _, p := range []string{"/api/v1/meta", "/api/v1/sockets", "/api/v1/ports/3000", "/api/v1/kill", "/api/v1/nothing", "/api"} {
				expect(t, e.do(t, req{path: p, headers: h}), 401, "unauthorized")
			}
			expect(t, e.do(t, req{method: "POST", path: "/api/v1/kill", headers: h, body: "{}"}), 401, "unauthorized")
		})
	}
	// A token in the query string is not accepted.
	expect(t, e.do(t, req{path: "/api/v1/meta?token=" + testToken, headers: map[string]string{"-Authorization": ""}}), 401, "unauthorized")
	// Percent-encoded path still hits the API guard.
	expect(t, e.do(t, req{path: "/%61pi/v1/meta", headers: map[string]string{"-Authorization": ""}}), 401, "unauthorized")
	expect(t, e.do(t, req{path: "/api/v1/meta"}), 200, "")
	expect(t, e.do(t, req{path: "/api/v1/meta", headers: map[string]string{"Authorization": "bearer " + testToken}}), 200, "")
}

func TestStaticNeedsNoToken(t *testing.T) {
	e := newEnv(t, newFakeSys(), result())
	w := e.do(t, req{path: "/", headers: map[string]string{"-Authorization": ""}})
	if w.Code != 200 || !strings.Contains(w.Body.String(), "<title>x</title>") {
		t.Fatalf("%d %s", w.Code, w.Body.String())
	}
	w = e.do(t, req{path: "/app.js", headers: map[string]string{"-Authorization": ""}})
	if w.Code != 200 || !strings.Contains(w.Header().Get("Content-Type"), "javascript") {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
	expect(t, e.do(t, req{path: "/missing.js"}), 404, "")
	expect(t, e.do(t, req{method: "POST", path: "/"}), 405, "")
}

func TestHostCheck(t *testing.T) {
	e := newEnv(t, newFakeSys(), result())
	bad := []string{"evil.com", "evil.com:48123", "127.0.0.1", "127.0.0.1:1", "127.0.0.1:48123.evil.com",
		"localhost", "localhost.:48123", "LOCALHOST:48123", "0.0.0.0:48123", "[::1]", "[::2]:48123", "192.168.1.5:48123", "127.0.0.1:48123 ", ""}
	for _, h := range bad {
		for _, p := range []string{"/", "/app.js", "/api/v1/meta", "/nonexistent"} {
			hdr := map[string]string{"Host": h}
			if h == "" {
				hdr = map[string]string{"-Host": ""}
			}
			expect(t, e.do(t, req{path: p, headers: hdr}), 403, "forbidden")
		}
	}
	// Host is checked before the token, so a bad Host never reaches auth.
	expect(t, e.do(t, req{path: "/api/v1/meta", headers: map[string]string{"Host": "evil.com", "-Authorization": ""}}), 403, "forbidden")
	for _, h := range []string{"127.0.0.1:48123", "localhost:48123", "[::1]:48123"} {
		expect(t, e.do(t, req{path: "/api/v1/meta", headers: map[string]string{"Host": h}}), 200, "")
		expect(t, e.do(t, req{path: "/", headers: map[string]string{"Host": h}}), 200, "")
	}
}

func TestOriginCheck(t *testing.T) {
	e := newEnv(t, newFakeSys(), result())
	for _, o := range []string{"http://evil.com", "null", "https://127.0.0.1:48123", "http://127.0.0.1", "http://127.0.0.1:1",
		"http://127.0.0.1:48123.evil.com", "http://localhost.evil.com:48123", "http://127.0.0.1:48123/", "HTTP://127.0.0.1:48123"} {
		for _, p := range []string{"/api/v1/meta", "/"} {
			expect(t, e.do(t, req{path: p, headers: map[string]string{"Origin": o}}), 403, "forbidden")
		}
	}
	for _, o := range []string{"http://127.0.0.1:48123", "http://localhost:48123", "http://[::1]:48123"} {
		expect(t, e.do(t, req{path: "/api/v1/meta", headers: map[string]string{"Origin": o}}), 200, "")
	}
	// Absent Origin is fine for GET.
	expect(t, e.do(t, req{path: "/api/v1/meta"}), 200, "")
}

func TestSecFetchSite(t *testing.T) {
	e := newEnv(t, newFakeSys(), result())
	for _, v := range []string{"cross-site", "same-site", "", "bogus"} {
		for _, p := range []string{"/api/v1/meta", "/"} {
			expect(t, e.do(t, req{path: p, headers: map[string]string{"Sec-Fetch-Site": v}}), 403, "forbidden")
		}
	}
	for _, v := range []string{"same-origin", "none"} {
		expect(t, e.do(t, req{path: "/api/v1/meta", headers: map[string]string{"Sec-Fetch-Site": v}}), 200, "")
	}
}

func TestPostRules(t *testing.T) {
	sys := newFakeSys(holder(500, "/tmp/x"))
	e := newEnv(t, sys, result())
	good := `{"pid":500,"start":"` + t0.Format("2006-01-02T15:04:05.999999999Z07:00") + `","dry_run":true}`
	post := func(h map[string]string, body string) int {
		return e.do(t, req{method: "POST", path: "/api/v1/kill", headers: h, body: body}).Code
	}
	if c := post(nil, good); c != 200 {
		t.Fatalf("baseline %d", c)
	}
	// POST without Origin.
	expect(t, e.do(t, req{method: "POST", path: "/api/v1/kill", headers: map[string]string{"-Origin": ""}, body: good}), 403, "forbidden")
	// Foreign Origin and cross-site fetch metadata on POST.
	expect(t, e.do(t, req{method: "POST", path: "/api/v1/kill", headers: map[string]string{"Origin": "http://evil.com"}, body: good}), 403, "forbidden")
	expect(t, e.do(t, req{method: "POST", path: "/api/v1/kill", headers: map[string]string{"Sec-Fetch-Site": "cross-site"}, body: good}), 403, "forbidden")
	// Classic form-CSRF content types and a missing one.
	for _, ct := range []string{"text/plain", "application/x-www-form-urlencoded", "multipart/form-data; boundary=x", "application/jsonx", "text/json", ""} {
		h := map[string]string{"Content-Type": ct}
		if ct == "" {
			h = map[string]string{"-Content-Type": ""}
		}
		expect(t, e.do(t, req{method: "POST", path: "/api/v1/kill", headers: h, body: good}), 415, "unsupported_media_type")
	}
	if c := post(map[string]string{"Content-Type": "application/json; charset=utf-8"}, good); c != 200 {
		t.Fatalf("charset param rejected: %d", c)
	}
	// Body size: 4 KiB is fine as a size, 4 KiB + 1 is refused, with and without Content-Length.
	big := `{"pid":500,"start":"x","dry_run":true,"signal":"` + strings.Repeat("a", 5*1024) + `"}`
	expect(t, e.do(t, req{method: "POST", path: "/api/v1/kill", body: big}), 413, "too_large")
	expect(t, e.do(t, req{method: "POST", path: "/api/v1/kill", body: big, chunked: true}), 413, "too_large")
	pad := 4096 + 1 - len(`{"pid":1,"x":""}`)
	expect(t, e.do(t, req{method: "POST", path: "/api/v1/kill", body: `{"pid":1,"x":"` + strings.Repeat("a", pad) + `"}`}), 413, "too_large")
	// Unknown fields, bad JSON, trailing data. allow_system is not a supported field.
	for _, b := range []string{`{"pid":500,"start":"` + t0.Format(timeFmt) + `","allow_system":true}`, `{"pid":500,"start":"` + t0.Format(timeFmt) + `","x":1}`,
		`not json`, ``, `[]`, `null`, good + good, good + " x", `{"pid":"500"}`} {
		expect(t, e.do(t, req{method: "POST", path: "/api/v1/kill", body: b}), 400, "invalid_request")
	}
	if len(sys.signals()) != 0 {
		t.Fatal("no signal may be sent by rejected requests")
	}
}

const timeFmt = "2006-01-02T15:04:05.999999999Z07:00"

func TestMethods(t *testing.T) {
	e := newEnv(t, newFakeSys(), result())
	for _, c := range []struct{ m, p, allow string }{
		{"POST", "/api/v1/meta", "GET"}, {"PUT", "/api/v1/meta", "GET"}, {"DELETE", "/api/v1/sockets", "GET"},
		{"POST", "/api/v1/sockets", "GET"}, {"POST", "/api/v1/ports/3000", "GET"}, {"PATCH", "/api/v1/ports/3000", "GET"},
		{"GET", "/api/v1/kill", "POST"}, {"PUT", "/api/v1/kill", "POST"}, {"DELETE", "/api/v1/kill", "POST"},
		{"OPTIONS", "/api/v1/kill", "POST"}, {"OPTIONS", "/api/v1/sockets", "GET"}, {"HEAD", "/api/v1/meta", "GET"},
	} {
		w := e.do(t, req{method: c.m, path: c.p})
		expect(t, w, 405, "method_not_allowed")
		if w.Header().Get("Allow") != c.allow {
			t.Fatalf("%s %s Allow=%q", c.m, c.p, w.Header().Get("Allow"))
		}
	}
	// CORS preflight shaped request from a foreign origin is refused with no CORS headers (checked in do()).
	expect(t, e.do(t, req{method: "OPTIONS", path: "/api/v1/kill", headers: map[string]string{
		"Origin": "http://evil.com", "Access-Control-Request-Method": "POST"}}), 403, "forbidden")
	expect(t, e.do(t, req{path: "/api/v1/unknown"}), 404, "not_found")
}

func TestNoCORSOnSuccess(t *testing.T) {
	// do() fails the test if any Access-Control-* header appears; exercise success paths.
	e := newEnv(t, newFakeSys(), result(holder(500, "/tmp/x")))
	for _, p := range []string{"/", "/api/v1/meta", "/api/v1/sockets", "/api/v1/ports/3000"} {
		w := e.do(t, req{path: p, headers: map[string]string{"Origin": testOrg}})
		if w.Code != 200 {
			t.Fatalf("%s %d", p, w.Code)
		}
	}
}
