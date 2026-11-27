package scan

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

var owner = regexp.MustCompile(`:([0-9]+)\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+\s+\d+\s+\d+\s+[0-9a-fA-F]+\s*$`)

func parseNetstat(s string) ([]record, error) {
	var out []record
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		line := sc.Text()
		f := strings.Fields(line)
		if len(f) < 5 || !(strings.HasPrefix(f[0], "tcp") || strings.HasPrefix(f[0], "udp")) {
			continue
		}
		proto := f[0][:3]
		family := strings.TrimPrefix(f[0], proto)
		if family != "4" && family != "6" && family != "46" {
			continue
		}
		if proto == "tcp" && (len(f) < 6 || f[5] != "LISTEN") {
			continue
		}
		m := owner.FindStringSubmatch(line)
		if m == nil {
			return nil, fmt.Errorf("cannot parse netstat owner: %s", line)
		}
		pid, _ := strconv.Atoi(m[1])
		if pid <= 0 {
			continue
		}
		i := strings.LastIndexByte(f[3], '.')
		if i < 0 {
			return nil, fmt.Errorf("invalid endpoint %q", f[3])
		}
		port, e := strconv.Atoi(f[3][i+1:])
		if e != nil || port == 0 {
			continue
		}
		addr := f[3][:i]
		if addr == "*" {
			if family == "4" {
				addr = "0.0.0.0"
			} else {
				addr = "::"
			}
		} else {
			ip := addr
			zone := ""
			if j := strings.LastIndexByte(ip, '%'); j >= 0 {
				zone = ip[j:]
				ip = ip[:j]
			}
			if parsed := net.ParseIP(ip); parsed != nil {
				addr = parsed.String() + zone
			}
		}
		out = append(out, record{Proto: proto, Family: family, Address: addr, Port: port, PID: pid, Reported: true})
	}
	return out, sc.Err()
}
func inventory(ctx context.Context) ([]record, []string) {
	var out []record
	var warnings []string
	for _, p := range []string{"tcp", "udp"} {
		b, e := exec.CommandContext(ctx, "netstat", "-anv", "-p", p).CombinedOutput()
		if e != nil {
			warnings = append(warnings, fmt.Sprintf("netstat %s unavailable: %v: %s", p, e, strings.TrimSpace(string(b))))
			continue
		}
		r, e := parseNetstat(string(b))
		if e != nil {
			warnings = append(warnings, e.Error())
			continue
		}
		out = append(out, r...)
	}
	return out, warnings
}
