package kill

import (
	"context"
	"github.com/tuannamm/portscope/internal/process"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

func TestTerminateChild(t *testing.T) {
	cmd := exec.Command("/bin/sleep", "30")
	if e := cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	h := process.Lookup(cmd.Process.Pid)
	if e := Send(System{}, h, syscall.SIGTERM, false); e != nil {
		t.Fatal(e)
	}
	if e := Wait(context.Background(), System{}, h, 2*time.Second); e != nil {
		t.Fatal(e)
	}
}
