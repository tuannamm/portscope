package scan

import (
	"strings"
	"testing"
)

func TestNetstat(t *testing.T) {
	lines := []string{
		"tcp46 0 0 *.12345 *.* LISTEN 0 0 1 1 Google Chrome He:80330 00104 00000008 0000000000000001 00000081 04000900 2 0 000000",
		"udp6 0 0 fe80::1%lo0.5353 *.* 0 0 1 1 mDNSResponder:270 00104 00000008 0000000000000001 00000081 04000900 2 0 000000",
		"udp46 0 0 *.12346 *.* 0 0 1 1 truncated na:42 00104 00000008 0000000000000001 00000081 04000900 2 0 000000",
		"tcp4 0 0 127.0.0.1.81 *.* ESTABLISHED 0 0 1 1 x:4 00104 00000008 0000000000000001 00000081 04000900 2 0 000000",
	}
	r, e := parseNetstat(strings.Join(lines, "\n"))
	if e != nil || len(r) != 3 {
		t.Fatalf("%+v %v", r, e)
	}
	if r[0].PID != 80330 || r[0].Family != "46" || r[0].Address != "::" || r[1].Address != "fe80::1%lo0" || r[2].Family != "46" {
		t.Fatalf("%+v", r)
	}
}
func TestMerge(t *testing.T) {
	a := []record{{Proto: "tcp", Family: "4", Address: "127.0.0.1", Port: 99, PID: 1}, {Proto: "tcp", Family: "4", Address: "127.0.0.1", Port: 99, PID: 2}}
	b := []record{{Proto: "tcp", Family: "4", Address: "127.0.0.1", Port: 99, PID: 1, Reported: true}, {Proto: "tcp", Family: "6", Address: "::1", Port: 99, PID: 3, Reported: true}}
	s := merge(a, b)
	if len(s) != 2 {
		t.Fatal(s)
	}
	for _, x := range s {
		if x.Family == "4" && (len(x.Holders) != 2 || x.Holders[0].ReportedOnly) {
			t.Fatal(x)
		}
		if x.Family == "6" && !x.Holders[0].ReportedOnly {
			t.Fatal(x)
		}
	}
}
