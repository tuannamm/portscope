package docker

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func unixServer(t *testing.T, handler http.Handler) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "docker.sock")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewUnstartedServer(handler)
	s.Listener = l
	s.Start()
	t.Cleanup(s.Close)
	return path
}

func TestDiscover(t *testing.T) {
	path := unixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.String() != "/containers/json" {
			t.Errorf("URL %s", r.URL)
		}
		_, _ = w.Write([]byte(`[{"Id":"abc","Names":["/web"],"Image":"nginx","State":"running","Labels":{"com.docker.compose.project":"demo","com.docker.compose.service":"web"},"Unknown":true,"Ports":[{"IP":"0.0.0.0","PrivatePort":80,"PublicPort":8080,"Type":"tcp"},{"IP":"::","PrivatePort":80,"PublicPort":8080,"Type":"tcp"},{"IP":"127.0.0.1","PrivatePort":53,"PublicPort":5353,"Type":"udp"},{"IP":"0.0.0.0","PrivatePort":100,"PublicPort":200,"Type":"tcp"},{"IP":"0.0.0.0","PrivatePort":101,"PublicPort":201,"Type":"tcp"}]},{"Id":"empty","Ports":[{"PrivatePort":90,"Type":"tcp"}]}]`))
	}))
	t.Setenv("DOCKER_HOST", "unix://"+path)
	ms, src, err := Discover(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if src.Socket != path || len(ms) != 5 {
		t.Fatalf("source=%+v mappings=%+v", src, ms)
	}
	if ms[0].Container != (Container{ID: "abc", Name: "web", Image: "nginx", ComposeProject: "demo", ComposeService: "web"}) || ms[4].HostPort != 201 || ms[4].ContainerPort != 101 {
		t.Fatalf("mappings: %+v", ms)
	}
}
func TestTimeout(t *testing.T) {
	path := unixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	t.Setenv("DOCKER_HOST", "unix://"+path)
	start := time.Now()
	_, _, err := Discover(context.Background())
	if !errors.Is(err, ErrUnavailable) || !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 2*time.Second {
		t.Fatalf("elapsed %v error %v", time.Since(start), err)
	}
}
func TestSocketCandidates(t *testing.T) {
	for _, tt := range []struct {
		host  string
		valid bool
	}{{"unix:///tmp/docker.sock", true}, {"tcp://localhost:2375", false}, {"unix://remote/path", false}, {"unix://relative", false}, {"unix:///tmp/x?foo=1", false}} {
		_, err := socketCandidates(tt.host, "/home/user")
		if (err == nil) != tt.valid || (!tt.valid && !errors.Is(err, ErrUnsupportedHost)) {
			t.Errorf("%q: %v", tt.host, err)
		}
	}
	paths, err := socketCandidates("", "/home/user")
	if err != nil || len(paths) != 5 || paths[0] != "/home/user/.docker/run/docker.sock" || paths[3] != "/home/user/.rd/docker.sock" || paths[4] != "/var/run/docker.sock" {
		t.Fatalf("%v %v", paths, err)
	}
}
func TestMatch(t *testing.T) {
	ms := []Mapping{{Proto: "tcp", HostIP: "0.0.0.0", HostPort: 80}, {Proto: "tcp", HostIP: "::", HostPort: 80}, {Proto: "tcp", HostIP: "127.0.0.1", HostPort: 80}, {Proto: "tcp", HostIP: "192.0.2.1", HostPort: 80}, {Proto: "udp", HostIP: "127.0.0.1", HostPort: 80}}
	for _, tt := range []struct {
		proto, family, address string
		input                  []Mapping
		want                   []MatchResult
	}{
		{"tcp", "4", "0.0.0.0", ms, []MatchResult{{ms[0], true}}},
		{"tcp", "6", "::", ms, []MatchResult{{ms[1], true}}},
		{"tcp", "46", "::", ms, []MatchResult{{ms[1], true}}},
		{"tcp", "4", "127.0.0.1", ms, []MatchResult{{ms[2], true}}},
		{"tcp", "4", "127.0.0.1", ms[:1], nil},
		{"tcp", "6", "::1", ms, nil},
		{"udp", "4", "127.0.0.1", ms, []MatchResult{{ms[4], true}}},
		{"tcp", "46", "::", ms[2:4], []MatchResult{{ms[2], false}, {ms[3], false}}},
		{"tcp", "6", "::", ms[2:4], nil},
		{"tcp", "4", "0.0.0.0", ms[2:4], []MatchResult{{ms[2], false}, {ms[3], false}}},
		{"tcp", "4", "bad", ms, nil},
	} {
		got := Match(tt.input, tt.proto, tt.family, tt.address, 80)
		if !reflect.DeepEqual(got, tt.want) {
			t.Errorf("%s %s %s: got %+v want %+v", tt.proto, tt.family, tt.address, got, tt.want)
		}
	}
}
func TestIsBackend(t *testing.T) {
	for _, name := range []string{"/Applications/Docker.app/Contents/MacOS/com.docker.backend", "vpnkit-bridge", "OrbStack", "OrbStack Helper", "rancher-desktop", "lima-hostagent", "limactl", "colima"} {
		if !IsBackend(name) {
			t.Errorf("not recognized: %s", name)
		}
	}
	for _, name := range []string{"", "ssh", "/usr/bin/node", "fake-com.docker.backend"} {
		if IsBackend(name) {
			t.Errorf("unexpected backend: %s", name)
		}
	}
}
func TestDeduplicate(t *testing.T) {
	a := MatchResult{Mapping: Mapping{Container: Container{ID: "a"}}}
	b := a
	b.Exact = true
	anonymous := MatchResult{}
	got := Deduplicate([]MatchResult{a, b, anonymous, anonymous})
	if !reflect.DeepEqual(got, []MatchResult{b, anonymous, anonymous}) {
		t.Fatalf("%+v", got)
	}
}

func TestProbe(t *testing.T) {
	path := unixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`[]`)) }))
	t.Setenv("DOCKER_HOST", "unix://"+path)
	status := Probe(context.Background())
	if !status.Available || status.Socket != path || status.Error != "" {
		t.Fatalf("available: %+v", status)
	}
	t.Setenv("DOCKER_HOST", "unix:///nonexistent")
	status = Probe(context.Background())
	if status.Available || status.Socket != "" || status.Error == "" {
		t.Fatalf("unavailable: %+v", status)
	}
	t.Logf("DOCKER_HOST=unix:///nonexistent Probe error: %s", status.Error)
	t.Setenv("DOCKER_HOST", "tcp://localhost:2375")
	status = Probe(context.Background())
	if status.Available || !strings.Contains(status.Error, "unsupported") {
		t.Fatalf("unsupported: %+v", status)
	}
}
func TestProbeTimeout(t *testing.T) {
	path := unixServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	t.Setenv("DOCKER_HOST", "unix://"+path)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	status := Probe(ctx)
	if status.Available || status.Error == "" || time.Since(start) > time.Second {
		t.Fatalf("status %+v elapsed %v", status, time.Since(start))
	}
}

func TestUnavailablePrefix(t *testing.T) {
	t.Run("DOCKER_HOST", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "missing.sock")
		t.Setenv("DOCKER_HOST", "unix://"+path)
		_, _, err := Discover(context.Background())
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("not unavailable: %v", err)
		}
		if strings.Count(err.Error(), "docker unavailable:") != 1 || !strings.HasPrefix(err.Error(), "docker unavailable: socket "+path+": ") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
	t.Run("fallbacks", func(t *testing.T) {
		dir := t.TempDir()
		paths := []string{filepath.Join(dir, "desktop.sock"), filepath.Join(dir, "orbstack.sock"), filepath.Join(dir, "colima.sock")}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		_, _, err := discoverCandidates(ctx, paths)
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("not unavailable: %v", err)
		}
		if strings.Count(err.Error(), "docker unavailable:") != 1 || !strings.HasPrefix(err.Error(), "docker unavailable: no reachable socket (tried: "+strings.Join(paths, ", ")+"); last error: socket "+paths[2]+": ") {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}
