package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tuannamm/portscope/internal/install"
	"github.com/tuannamm/portscope/internal/model"
)

func TestVersionCommand(t *testing.T) {
	var out bytes.Buffer
	if err := runVersion(nil, &out); err != nil || strings.TrimSpace(out.String()) != version || version != "0.4.0" {
		t.Fatalf("%q %v", out.String(), err)
	}
	if runVersion([]string{"x"}, &out) == nil {
		t.Fatal("extra args accepted")
	}
}

func scanWith(ports ...int) func(context.Context) (model.Result, error) {
	return func(context.Context) (model.Result, error) {
		var r model.Result
		for _, p := range ports {
			r.Sockets = append(r.Sockets, model.Socket{Proto: "tcp", Port: p})
		}
		return r, nil
	}
}

func TestFreeCommand(t *testing.T) {
	bind := func(_ string, p int) bool { return p != 3002 }
	run := func(args ...string) (string, string, error) {
		var o, e bytes.Buffer
		err := runFreeWith(context.Background(), args, scanWith(3000, 3001), bind, &o, &e)
		return o.String(), e.String(), err
	}
	o, e, err := run()
	if err != nil || o != "3003\n" || !strings.Contains(e, "Note:") {
		t.Fatalf("%q %q %v", o, e, err)
	}
	if o, _, _ = run("3000", "--count", "2"); o != "3003\n3004\n" {
		t.Fatal(o)
	}
	if o, _, _ = run("--count=2", "4000"); o != "4000\n4001\n" {
		t.Fatal(o)
	}
	o, _, err = run("--json", "--udp", "3000")
	var j struct {
		Proto string
		Ports []int
	}
	if err != nil || json.Unmarshal([]byte(o), &j) != nil || j.Proto != "udp" || j.Ports[0] != 3000 {
		t.Fatalf("%q %v", o, err)
	}
	for _, a := range [][]string{{"0"}, {"70000"}, {"abc"}, {"--count", "0"}, {"--count", "21"}, {"1", "2"}} {
		if _, _, err := run(a...); err == nil {
			t.Fatalf("%v accepted", a)
		}
	}
	// None free: ports found so far are printed and the exit is an error.
	var out, errb bytes.Buffer
	err = runFreeWith(context.Background(), []string{"65534", "--count", "3"}, scanWith(), func(string, int) bool { return true }, &out, &errb)
	if err == nil || out.String() != "65534\n65535\n" {
		t.Fatalf("%q %v", out.String(), err)
	}
}

func sandboxEnv(t *testing.T) install.Env {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	src := filepath.Join(root, "build", "portscope-src")
	os.MkdirAll(filepath.Dir(src), 0o755)
	os.WriteFile(src, []byte("binary"), 0o755)
	home := filepath.Join(root, "home")
	os.MkdirAll(home, 0o755)
	return install.Env{Home: home, Exe: src, Path: "/usr/bin", Version: version, TempRoots: []string{filepath.Join(root, "none")},
		Confirm: func(string) bool { return true }, Typed: func(string) string { return "" }}
}

func TestInstallUninstallCommands(t *testing.T) {
	env := sandboxEnv(t)
	prefix := filepath.Join(filepath.Dir(env.Home), "prefix")
	var out, errb bytes.Buffer
	if err := runInstallWith([]string{"--prefix", prefix}, env, &out, &errb); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Installed "+filepath.Join(prefix, "portscope")) || !strings.Contains(out.String(), "not on your PATH") {
		t.Fatal(out.String())
	}
	if err := runInstallWith([]string{"extra"}, env, &out, &errb); err == nil {
		t.Fatal("extra args accepted")
	}
	out.Reset()
	if err := runUninstallWith([]string{"--dry-run"}, env, &out, &errb); err != nil || !strings.Contains(out.String(), "nothing was removed") {
		t.Fatal(err, out.String())
	}
	if _, err := os.Stat(filepath.Join(prefix, "portscope")); err != nil {
		t.Fatal("dry run removed the binary")
	}
	if err := runUninstallWith([]string{"--yes"}, env, &out, &errb); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(prefix, "portscope")); err == nil {
		t.Fatal("binary remains")
	}
}

func TestHomeIsNeverTheRealOne(t *testing.T) {
	// Guard: the sandbox helpers must not point at the real home directory.
	real, _ := os.UserHomeDir()
	if env := sandboxEnv(t); strings.HasPrefix(env.Home, real+"/Library") || env.Home == real {
		t.Fatal("sandbox uses the real home")
	}
}
