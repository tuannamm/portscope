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

var columnOwner = regexp.MustCompile(`:([0-9]+)$`)
var owner = regexp.MustCompile(`:([0-9]+)\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+\s+\d+\s+\d+\s+[0-9a-fA-F]+\s*$`)

func parseNetstat(s string) ([]record, error) {
	var out []record
	bad := 0
	ownerEnd := -1
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		line := sc.Text()
		if i := strings.Index(line, "process:pid"); i >= 0 {
			ownerEnd = i + len("process:pid")
			continue
		}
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
		if f[3] == "*.*" {
			continue
		} // Unbound UDP is outside this inventory.
		var m []string
		if ownerEnd > 0 && len(line) >= ownerEnd { // The column is right-aligned; tolerate names containing spaces.
			prefix := strings.TrimRight(line[:ownerEnd], " ")
			m = columnOwner.FindStringSubmatch(prefix)
			// Some netstat versions shrink endpoint columns relative to their header.
			// In that case use the anchored suffix format below.
			if len(line) > ownerEnd && line[ownerEnd] != ' ' {
				m = nil
			}
		}
		if m == nil {
			m = owner.FindStringSubmatch(line)
		}
		if m == nil {
			bad++
			continue
		}
		pid, _ := strconv.Atoi(m[1])
		if pid <= 0 {
			continue
		}
		i := strings.LastIndexByte(f[3], '.')
		if i < 0 {
			bad++
			continue
		}
		port, e := strconv.Atoi(f[3][i+1:])
		if e != nil || port < 0 || port > 65535 {
			bad++
			continue
		}
		if port == 0 {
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
			} else {
				bad++
				continue
			}
		}
		out = append(out, record{Proto: proto, Family: family, Address: addr, Port: port, PID: pid, Reported: true})
	}
	if err := sc.Err(); err != nil {
		return out, fmt.Errorf("netstat skipped %d malformed lines; read error: %w", bad, err)
	}
	if bad > 0 {
		return out, fmt.Errorf("netstat skipped %d malformed lines", bad)
	}
	return out, nil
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
			warnings = append(warnings, p+": "+e.Error())
		}
		out = append(out, r...)
	}
	return out, warnings
}
