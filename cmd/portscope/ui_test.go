package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

func TestUIArgsRejected(t *testing.T) {
	for _, a := range [][]string{{"--port", "70000"}, {"--port", "-1"}, {"extra"}, {"--addr", "0.0.0.0"}, {"--host", "0.0.0.0"}} {
		err := runUIWith(context.Background(), a, io.Discard, io.Discard, func(string) error { t.Fatal("opened"); return nil })
		if err == nil {
			t.Fatalf("%v accepted", a)
		}
	}
}

func TestUIServesAndShutsDown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	out, errOut := &lockedBuf{}, &lockedBuf{}
	opened := make(chan string, 1)
	done := make(chan error, 1)
	go func() {
		done <- runUIWith(ctx, []string{"--port", "0"}, out, errOut, func(u string) error { opened <- u; return nil })
	}()
	var url string
	select {
	case url = <-opened:
	case <-time.After(5 * time.Second):
		t.Fatal("browser not opened")
	}
	m := regexp.MustCompile(`^http://127\.0\.0\.1:(\d+)/#token=([A-Za-z0-9_-]{43})$`).FindStringSubmatch(url)
	if m == nil || strings.TrimSpace(out.String()) != url {
		t.Fatalf("url %q stdout %q", url, out.String())
	}
	api := "http://127.0.0.1:" + m[1] + "/api/v1/meta"
	r, _ := http.NewRequest("GET", api, nil)
	if resp, err := http.DefaultClient.Do(r); err != nil || resp.StatusCode != 401 {
		t.Fatalf("%v %v", resp, err)
	}
	r.Header.Set("Authorization", "Bearer "+m[2])
	resp, err := http.DefaultClient.Do(r)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("%v %v", resp, err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(b), `"version":"`+version+`"`) {
		t.Fatal(string(b))
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no graceful shutdown")
	}
}

func TestUINoOpen(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	out := &lockedBuf{}
	done := make(chan error, 1)
	go func() {
		done <- runUIWith(ctx, []string{"--no-open"}, out, io.Discard, func(string) error { t.Error("opened despite --no-open"); return nil })
	}()
	time.Sleep(300 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
