package main

import (
	"context"
	"encoding/json"
	"github.com/tuannamm/portscope/internal/model"
	"reflect"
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
	user := model.Holder{PID: 80330, Category: "user"}
	system := model.Holder{PID: 270, Category: "system"}
	sockets := []model.Socket{
		{Port: 5353, Holders: []model.Holder{system, user}},
		{Port: 5000, HiddenByDefault: true, HiddenReason: "system", Holders: []model.Holder{system, system}},
		{Port: 60000, HiddenByDefault: true, HiddenReason: "ephemeral_udp", Holders: []model.Holder{system, user, user}},
	}
	before, _ := json.Marshal(sockets)
	for _, all := range []bool{false, true} {
		got, counts := listVisibility(sockets, all)
		if counts.System != 4 || counts.EphemeralUDP != 2 {
			t.Fatalf("counts must be rows with system precedence: %+v", counts)
		}
		if all {
			if !reflect.DeepEqual(got, sockets) {
				t.Fatalf("--all dropped data: %+v", got)
			}
		} else {
			if len(got) != 1 || got[0].Port != 5353 || len(got[0].Holders) != 1 || !reflect.DeepEqual(got[0].Holders[0], user) {
				t.Fatalf("mixed socket should retain only user: %+v", got)
			}
			data, err := json.Marshal(got)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(data), `"category":"system"`) {
				t.Fatalf("system row in default JSON: %s", data)
			}
		}
		after, _ := json.Marshal(sockets)
		if string(before) != string(after) {
			t.Fatalf("scan inventory mutated: %s", after)
		}
	}
}
