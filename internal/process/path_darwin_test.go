package process

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestExecutableThroughRelativeSymlink(t *testing.T) {
	d := t.TempDir()
	if e := os.Symlink("/bin/sleep", filepath.Join(d, "child")); e != nil {
		t.Fatal(e)
	}
	cmd := exec.Command("./child", "30")
	cmd.Dir = d
	if e := cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	var path string
	for range 20 {
		h := Lookup(cmd.Process.Pid)
		path = h.Executable.Value
		if path == "/bin/sleep" {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("kernel executable path = %q", path)
}
