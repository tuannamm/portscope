package scan

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"testing"
	"time"
)

func TestListenerChild(t *testing.T) {
	if os.Getenv("PORTSCOPE_TEST_CHILD") != "1" {
		return
	}
	f := os.NewFile(3, "listener")
	if f == nil {
		os.Exit(2)
	}
	fmt.Println("ready")
	time.Sleep(30 * time.Second)
	os.Exit(0)
}
func TestRealListeners(t *testing.T) {
	type entry struct {
		network, address, family string
		port                     int
	}
	var entries []entry
	var first *net.TCPListener
	var closers []func() error
	for _, v := range []struct{ network, address, family string }{{"tcp4", "127.0.0.1:0", "4"}, {"tcp4", "0.0.0.0:0", "4"}, {"tcp6", "[::1]:0", "6"}, {"tcp", "[::]:0", "46"}, {"udp4", "127.0.0.1:0", "4"}, {"udp6", "[::1]:0", "6"}} {
		if v.network[:3] == "tcp" {
			l, e := net.Listen(v.network, v.address)
			if e != nil {
				t.Fatal(e)
			}
			closers = append(closers, l.Close)
			if first == nil {
				first = l.(*net.TCPListener)
			}
			entries = append(entries, entry{v.network, v.address, v.family, l.Addr().(*net.TCPAddr).Port})
		} else {
			l, e := net.ListenPacket(v.network, v.address)
			if e != nil {
				t.Fatal(e)
			}
			closers = append(closers, l.Close)
			entries = append(entries, entry{v.network, v.address, v.family, l.LocalAddr().(*net.UDPAddr).Port})
		}
	}
	defer func() {
		for _, f := range closers {
			f()
		}
	}()
	f, e := first.File()
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestListenerChild$")
	cmd.Env = append(os.Environ(), "PORTSCOPE_TEST_CHILD=1")
	cmd.ExtraFiles = []*os.File{f}
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	time.Sleep(200 * time.Millisecond)
	r, e := Scan(context.Background())
	if e != nil {
		t.Fatal(e)
	}
	for i, v := range entries {
		found := map[int]bool{}
		for _, s := range r.Sockets {
			if s.Port == v.port && s.Proto == v.network[:3] && s.Family == v.family {
				for _, h := range s.Holders {
					if !h.ReportedOnly {
						found[h.PID] = true
					}
				}
			}
		}
		if !found[os.Getpid()] || (i == 0 && !found[cmd.Process.Pid]) {
			t.Errorf("%s %s port %s family %s: holders %v warnings %v", v.network, v.address, strconv.Itoa(v.port), v.family, found, r.Warnings)
		}
	}
}

func TestPythonHTTPServer(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 absent")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, python, "-u", "-m", "http.server", "0", "--bind", "127.0.0.1")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	ready := make(chan string, 1)
	go func() {
		s := bufio.NewScanner(stdout)
		if s.Scan() {
			ready <- s.Text()
		} else {
			ready <- ""
		}
	}()
	var line string
	select {
	case line = <-ready:
	case <-ctx.Done():
		t.Fatal("Python server readiness timed out")
	}
	match := regexp.MustCompile(`port ([0-9]+)`).FindStringSubmatch(line)
	if len(match) != 2 {
		t.Fatalf("Python readiness: %q", line)
	}
	port, err := strconv.Atoi(match[1])
	if err != nil {
		t.Fatal(err)
	}
	result, err := Scan(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range result.Sockets {
		if s.Port == port && s.Address == "127.0.0.1" {
			for _, h := range s.Holders {
				if h.PID == cmd.Process.Pid {
					if h.App.Reason != "" || h.App.Value != "http.server" {
						t.Fatalf("Python app = %+v, executable %+v argv %+v", h.App, h.Executable, h.Argv)
					}
					return
				}
			}
		}
	}
	t.Fatalf("Python listener missing on port %d: %v", port, result.Warnings)
}
