package classify

import (
	"errors"
	"strings"
	"testing"

	"github.com/tuannamm/portscope/internal/model"
)

func TestHolder(t *testing.T) {
	own := model.Holder{PID: 42, UID: model.Known(uint32(502)), Executable: model.Known("/opt/homebrew/bin/node")}
	for _, tt := range []struct {
		name             string
		h                model.Holder
		category, reason string
	}{
		{"own", own, "user", "owned by you"},
		{"unreadable own executable", model.Holder{PID: 42, UID: own.UID, Executable: model.Unknown[string]("gone")}, "user", "owned by you (executable unavailable)"},
		{"unknown owner", model.Holder{PID: 42, UID: model.Unknown[uint32]("denied"), Executable: model.Unknown[string]("gone")}, "user", "no evidence"},
		{"foreign", model.Holder{PID: 42, UID: model.Known(uint32(65)), User: model.Known("_mdnsresponder")}, "system", "owned by _mdnsresponder (uid 65)"},
		{"init", model.Holder{PID: 1}, "system", "PID 1"},
		{"system executable", model.Holder{PID: 42, UID: own.UID, Executable: model.Known("/System/Library/ControlCenter")}, "system", "executable under /System"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			category, reason := Holder(tt.h, 502)
			if category != tt.category || !strings.Contains(reason, tt.reason) {
				t.Fatalf("%s: %s", category, reason)
			}
		})
	}
}

func TestAnnotate(t *testing.T) {
	user := model.Holder{PID: 42, UID: model.Known(uint32(502))}
	system := model.Holder{PID: 1}
	for _, tt := range []struct {
		name, proto string
		port        int
		holders     []model.Holder
		reason      string
	}{
		{"system", "tcp", 5000, []model.Holder{system}, "system"},
		{"mixed", "tcp", 5000, []model.Holder{system, user}, ""},
		{"empty", "tcp", 5000, nil, ""},
		{"first ephemeral", "udp", 49152, []model.Holder{user}, "ephemeral_udp"},
		{"last ephemeral", "udp", 65535, []model.Holder{user}, "ephemeral_udp"},
		{"regular udp", "udp", 5353, []model.Holder{user}, ""},
		{"below range", "udp", 49151, []model.Holder{user}, ""},
		{"tcp ephemeral", "tcp", 49152, []model.Holder{user}, ""},
		{"system precedence", "udp", 49152, []model.Holder{system}, "system"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sockets := []model.Socket{{Proto: tt.proto, Port: tt.port, Holders: tt.holders}}
			Annotate(sockets, 502, PortRange{49152, 65535})
			s := sockets[0]
			if s.HiddenReason != tt.reason || s.HiddenByDefault != (tt.reason != "") {
				t.Fatalf("%+v", s)
			}
			for _, h := range s.Holders {
				if h.Category == "" || h.CategoryReason == "" {
					t.Fatalf("unclassified: %+v", h)
				}
			}
		})
	}
}

func TestEphemeralRange(t *testing.T) {
	for _, tt := range []struct {
		first, last uint32
		fail        string
		want        PortRange
	}{
		{60000, 65000, "", PortRange{60000, 65000}},
		{60000, 65000, "net.inet.ip.portrange.first", PortRange{49152, 65535}},
		{60000, 65000, "net.inet.ip.portrange.last", PortRange{49152, 65535}},
		{0, 65000, "", PortRange{49152, 65535}}, {65000, 60000, "", PortRange{49152, 65535}}, {49152, 65536, "", PortRange{49152, 65535}},
	} {
		got := readPorts(func(name string) (uint32, error) {
			if name == tt.fail {
				return 0, errors.New("unavailable")
			}
			if name == "net.inet.ip.portrange.first" {
				return tt.first, nil
			}
			return tt.last, nil
		})
		if got != tt.want {
			t.Errorf("%+v: %+v", tt, got)
		}
	}
}
