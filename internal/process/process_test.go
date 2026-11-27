package process

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

func TestParseArgs(t *testing.T) {
	b := make([]byte, 4)
	binary.NativeEndian.PutUint32(b, 3)
	b = append(b, []byte("/bin/test\x00\x00\x00test\x00hello world\x00\x00ENV=x\x00")...)
	exe, a, e := ParseArgs(b)
	if e != nil || exe != "/bin/test" || len(a) != 3 || a[1] != "hello world" || a[2] != "" {
		t.Fatalf("%q %q %v", exe, a, e)
	}
	if _, _, e = ParseArgs(b[:9]); e == nil {
		t.Fatal("expected truncated error")
	}
}
func TestBranch(t *testing.T) {
	d := t.TempDir()
	git := filepath.Join(d, ".git")
	if e := os.Mkdir(git, 0700); e != nil {
		t.Fatal(e)
	}
	head := filepath.Join(git, "HEAD")
	os.WriteFile(head, []byte("ref: refs/heads/main\n"), 0600)
	if x, e := Branch(d); e != nil || x != "main" {
		t.Fatal(x, e)
	}
	os.WriteFile(head, []byte("0123456789abcdef\n"), 0600)
	if x, e := Branch(d); e != nil || x != "0123456" {
		t.Fatal(x, e)
	}
	w := t.TempDir()
	os.WriteFile(filepath.Join(w, ".git"), []byte("gitdir: "+git+"\n"), 0600)
	if x, e := Branch(w); e != nil || x != "0123456" {
		t.Fatal(x, e)
	}
	if _, e := Branch(t.TempDir()); e == nil {
		t.Fatal("expected no repo")
	}
}

func TestRelativeWorktreeAndSymbolicHEAD(t *testing.T) {
	d := t.TempDir()
	g := filepath.Join(d, "metadata")
	w := filepath.Join(d, "worktree")
	if e := os.MkdirAll(g, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.MkdirAll(w, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(w, ".git"), []byte("gitdir: ../metadata\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(g, "HEAD"), []byte("ref: refs/remotes/origin/main\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if b, e := Branch(w); e != nil || b != "refs/remotes/origin/main" {
		t.Fatal(b, e)
	}
}
