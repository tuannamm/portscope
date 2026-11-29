package kill

import (
	"github.com/tuannamm/portscope/internal/classify"
	"github.com/tuannamm/portscope/internal/model"
	"syscall"
	"testing"
	"time"
)

type fake struct {
	h    model.Holder
	sent bool
}

func (f *fake) Lookup(int) model.Holder          { return f.h }
func (f *fake) Signal(int, syscall.Signal) error { f.sent = true; return nil }
func TestIdentity(t *testing.T) {
	h := model.Holder{PID: 123, Start: model.Known(time.Unix(100, 0)), Executable: model.Known("/tmp/test")}
	f := &fake{h: h}
	if e := Send(f, h, syscall.SIGTERM, false); e != nil || !f.sent {
		t.Fatal(e)
	}
	f.sent = false
	f.h.Start = model.Known(time.Unix(101, 0))
	if e := Send(f, h, syscall.SIGTERM, false); e == nil || f.sent {
		t.Fatal("signalled reused pid")
	}
	f.h = h
	f.h.Executable = model.Known("/usr/sbin/test")
	if e := Send(f, h, syscall.SIGTERM, false); e == nil {
		t.Fatal("system process allowed")
	}
}

type missing struct{ fake }

func (*missing) Exists(int) (bool, error) { return false, nil }
func TestMissingPIDMessage(t *testing.T) {
	f := &missing{}
	h := model.Holder{PID: 99998, Start: model.Unknown[time.Time]("unavailable")}
	if e := Check(f, h, false); e == nil || e.Error() != "PID 99998 not found" || f.sent {
		t.Fatal(e)
	}
}

func TestSharedSystemRoots(t *testing.T) {
	for _, path := range []string{"/System", "/System/Library/test", "/usr/libexec/test", "/usr/sbin/test", "/sbin/test", "/Systematic/test", "/usr/sbin-other/test", "/usr/bin/test", "/opt/homebrew/bin/node"} {
		category, _ := classify.Holder(model.Holder{PID: 42, UID: model.Known(uint32(502)), Executable: model.Known(path)}, 502)
		if protected(path) != (category == "system") {
			t.Errorf("kill and classify disagree for %s", path)
		}
	}
}
