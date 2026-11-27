package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"

	"github.com/tuannamm/portscope/internal/model"
)

// TestWebListenerChild is the disposable listener process; it only runs when
// re-executed by TestKillOverHTTP with the listening socket as fd 3.
func TestWebListenerChild(t *testing.T) {
	if os.Getenv("PORTSCOPE_WEB_TEST_CHILD") != "1" {
		return
	}
	time.Sleep(60 * time.Second)
	os.Exit(0)
}

func TestKillOverHTTP(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	f, err := ln.(*net.TCPListener).File()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestWebListenerChild$")
	cmd.Env = append(os.Environ(), "PORTSCOPE_WEB_TEST_CHILD=1")
	cmd.ExtraFiles = []*os.File{f}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	// Only the child holds the socket from here on.
	f.Close()
	ln.Close()
	time.Sleep(200 * time.Millisecond)
	childPID := cmd.Process.Pid

	srvLn, err := Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	if a := srvLn.Addr().(*net.TCPAddr); !a.IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("not bound to loopback: %v", a)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, srvLn, Config{Token: testToken, Version: "itest"}) }()
	base := fmt.Sprintf("127.0.0.1:%d", srvLn.Addr().(*net.TCPAddr).Port)
	client := &http.Client{Timeout: 15 * time.Second}
	call := func(method, path string, body any) (int, []byte) {
		var rd *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		} else {
			rd = bytes.NewReader(nil)
		}
		r, _ := http.NewRequest(method, "http://"+base+path, rd)
		r.Header.Set("Authorization", "Bearer "+testToken)
		if method == "POST" {
			r.Header.Set("Origin", "http://"+base)
			r.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		buf.ReadFrom(resp.Body)
		return resp.StatusCode, buf.Bytes()
	}

	// The child's listener is visible through the API.
	status, b := call("GET", fmt.Sprintf("/api/v1/ports/%d", port), nil)
	if status != 200 {
		t.Fatalf("%d %s", status, b)
	}
	var res struct{ Sockets []model.Socket }
	if err := json.Unmarshal(b, &res); err != nil {
		t.Fatal(err)
	}
	var holder *model.Holder
	for _, s := range res.Sockets {
		for i, h := range s.Holders {
			if h.PID == childPID {
				holder = &s.Holders[i]
			}
		}
	}
	if holder == nil || holder.Start.Reason != "" {
		t.Fatalf("child %d not found as holder: %s", childPID, b)
	}
	// And in the full list.
	if status, b = call("GET", "/api/v1/sockets", nil); status != 200 || !bytes.Contains(b, []byte(fmt.Sprintf(`"port":%d`, port))) {
		t.Fatalf("%d: port %d missing from /sockets", status, port)
	}

	// A stale start time must not kill anything.
	wrong := holder.Start.Value.Add(time.Second)
	if status, _ = call("POST", "/api/v1/kill", map[string]any{"pid": childPID, "start": wrong, "port": port}); status != 409 {
		t.Fatalf("stale start: %d", status)
	}
	if err := syscall.Kill(childPID, 0); err != nil {
		t.Fatalf("child died on rejected request: %v", err)
	}
	// Dry run, then the real thing.
	req := map[string]any{"pid": childPID, "start": holder.Start.Value, "port": port}
	req["dry_run"] = true
	if status, b = call("POST", "/api/v1/kill", req); status != 200 || !bytes.Contains(b, []byte("would_signal")) {
		t.Fatalf("dry run: %d %s", status, b)
	}
	if err := syscall.Kill(childPID, 0); err != nil {
		t.Fatalf("dry run killed the child: %v", err)
	}
	req["dry_run"] = false
	if status, b = call("POST", "/api/v1/kill", req); status != 200 || !bytes.Contains(b, []byte(`"outcome":"exited"`)) {
		t.Fatalf("kill: %d %s", status, b)
	}
	cmd.Wait() // reap so the PID is really gone
	if err := syscall.Kill(childPID, 0); err == nil {
		t.Fatal("child still alive after kill")
	}
	if status, _ = call("GET", fmt.Sprintf("/api/v1/ports/%d", port), nil); status != 404 {
		t.Fatalf("port still reported after kill: %d", status)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("server did not shut down")
	}
}

func TestRunRefusesNonLoopback(t *testing.T) {
	ln, err := net.Listen("tcp4", "0.0.0.0:0")
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	if err := Run(context.Background(), ln, Config{Token: "t"}); err == nil {
		t.Fatal("served on a non-loopback listener")
	}
}
