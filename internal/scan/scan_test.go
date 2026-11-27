package scan

import (
	"os"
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

func TestRealNetstatFixtures(t *testing.T) {
	for _, proto := range []string{"tcp", "udp"} {
		b, e := os.ReadFile("testdata/netstat-" + proto + ".txt")
		if e != nil {
			t.Fatal(e)
		}
		rows, e := parseNetstat(string(b))
		if e != nil || len(rows) == 0 {
			t.Fatalf("%s: %d rows %v", proto, len(rows), e)
		}
		if proto == "udp" {
			found := false
			for _, r := range rows {
				if r.PID == 80330 {
					found = true
				}
			}
			if !found {
				t.Fatal("lost name with spaces")
			}
		}
		bad := proto + "4 0 0 malformed *.* "
		if proto == "tcp" {
			bad += "LISTEN "
		}
		bad += "broken owner"
		got, e := parseNetstat(string(b) + "\n" + bad + "\n")
		if len(got) != len(rows) || e == nil || !strings.Contains(e.Error(), "1 malformed") {
			t.Fatalf("lost good rows: %d %d %v", len(got), len(rows), e)
		}
	}
}
func TestHeaderOwnerColumn(t *testing.T) {
	header := "Proto Recv-Q Send-Q Local Foreign State             process:pid    state\n"
	end := strings.Index(header, "process:pid") + len("process:pid")
	line := "tcp4 0 0 *.80 *.* LISTEN"
	line += strings.Repeat(" ", end-len(line)-len("name has spaces:123")) + "name has spaces:123" + "    future-format"
	r, e := parseNetstat(header + line)
	if e != nil || len(r) != 1 || r[0].PID != 123 {
		t.Fatal(r, e)
	}
}
