package main

import (
	"context"
	"github.com/tuannamm/portscope/internal/model"
	"strings"
	"syscall"
	"testing"
	"time"
)

type fakeSignaller struct {
	h                model.Holder
	lookups, signals int
	reused           bool
}

func (f *fakeSignaller) Lookup(int) model.Holder {
	f.lookups++
	h := f.h
	if f.reused && f.lookups > 1 {
		h.Start = model.Known(h.Start.Value.Add(time.Second))
	}
	return h
}
func (f *fakeSignaller) Signal(int, syscall.Signal) error { f.signals++; return nil }
func (f *fakeSignaller) Exited(int) bool                  { return true }
func TestKillResolutionAndSafety(t *testing.T) {
	h := model.Holder{PID: 123, Start: model.Known(time.Unix(100, 0)), Executable: model.Known("/tmp/child")}
	for _, tc := range []struct {
		name    string
		args    []string
		holders []model.Holder
		path    string
		reused  bool
		want    string
		signals int
	}{
		{name: "unused port", args: []string{"123", "--yes"}, want: "port 123 is not in use"},
		{name: "flags first unused", args: []string{"--yes", "123"}, want: "port 123 is not in use"},
		{name: "several holders", args: []string{"123", "--yes"}, holders: []model.Holder{h, {PID: 456}}, want: "multiple holders"},
		{name: "not a holder", args: []string{"123", "--pid", "456", "--yes"}, holders: []model.Holder{h}, want: "not a reported holder"},
		{name: "direct protected", args: []string{"--pid", "123", "--yes"}, path: "/usr/sbin/test", want: "protected system"},
		{name: "direct reused", args: []string{"--pid", "123", "--yes"}, reused: true, want: "identity changed"},
		{name: "direct allowed", args: []string{"--yes", "--pid", "123"}, signals: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &fakeSignaller{h: h, reused: tc.reused}
			if tc.path != "" {
				f.h.Executable = model.Known(tc.path)
			}
			scanner := func(context.Context) (model.Result, error) {
				return model.Result{Sockets: []model.Socket{{Port: 123, Holders: tc.holders}}}, nil
			}
			err := runKillWith(tc.args, scanner, f, func(string) bool { return false })
			if tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Fatalf("got %v want %s", err, tc.want)
			}
			if tc.want == "" && err != nil {
				t.Fatal(err)
			}
			if f.signals != tc.signals {
				t.Fatalf("signals %d", f.signals)
			}
		})
	}
}
func TestFlagOrder(t *testing.T) {
	for _, a := range [][]string{{"--json", "3000"}, {"3000", "--json"}} {
		got := orderedFlags(a, nil)
		if strings.Join(got, " ") != "--json 3000" {
			t.Fatal(got)
		}
	}
}
func TestTableCells(t *testing.T) {
	h := model.Holder{Cwd: model.Known("/"), Branch: model.Unknown[string]("no repo")}
	if project(h) != "—" || cell(model.Unknown[string]("denied")) != "—" {
		t.Fatal("verbose table")
	}
}

func TestPreflightRefusesWithoutPrompt(t *testing.T) {
	h := model.Holder{PID: 123, Start: model.Known(time.Unix(100, 0)), Executable: model.Known("/usr/sbin/test")}
	f := &fakeSignaller{h: h}
	prompted := false
	err := runKillWith([]string{"--pid", "123"}, func(context.Context) (model.Result, error) { return model.Result{}, nil }, f, func(string) bool { prompted = true; return true })
	if err == nil || !strings.Contains(err.Error(), "protected system") || prompted || f.signals != 0 {
		t.Fatalf("err %v prompted %v signals %d", err, prompted, f.signals)
	}
}
func TestIdentityRecheckedAfterPrompt(t *testing.T) {
	h := model.Holder{PID: 123, Start: model.Known(time.Unix(100, 0)), Executable: model.Known("/tmp/child")}
	f := &fakeSignaller{h: h}
	err := runKillWith([]string{"--pid", "123"}, func(context.Context) (model.Result, error) { return model.Result{}, nil }, f, func(string) bool { f.h.Start = model.Known(time.Unix(101, 0)); return true })
	if err == nil || !strings.Contains(err.Error(), "identity changed") || f.signals != 0 {
		t.Fatalf("%v signals %d", err, f.signals)
	}
}
func TestProjectHome(t *testing.T) {
	t.Setenv("HOME", "/Users/test")
	for _, tc := range []struct{ cwd, want string }{{"/Users/test", "~"}, {"/Users/test/project", "~/project"}, {"/Users/test-other/project", "/Users/test-other/project"}} {
		h := model.Holder{Cwd: model.Known(tc.cwd), Branch: model.Unknown[string]("no repo")}
		if got := project(h); got != tc.want {
			t.Fatal(got, tc.want)
		}
	}
}

func TestListVisibility(t *testing.T) {
	sockets := []model.Socket{{Port: 3000}, {Port: 5000, HiddenByDefault: true, HiddenReason: "system"}, {Port: 60000, HiddenByDefault: true, HiddenReason: "ephemeral_udp"}}
	for _, all := range []bool{false, true} {
		got, counts := listVisibility(sockets, all)
		if counts.System != 1 || counts.EphemeralUDP != 1 {
			t.Fatalf("%+v", counts)
		}
		want := 1
		if all {
			want = 3
		}
		if len(got) != want || len(sockets) != 3 {
			t.Fatalf("%+v", got)
		}
	}
}
