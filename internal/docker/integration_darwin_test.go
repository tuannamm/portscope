//go:build darwin

package docker

import (
	"context"
	"errors"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestDockerIntegration(t *testing.T) {
	ms, src, err := Discover(context.Background())
	if errors.Is(err, ErrUnavailable) {
		t.Skipf("Docker unavailable: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "docker", "ps", "--format", "{{.Names}} {{.Ports}}").CombinedOutput()
	if err != nil {
		t.Skipf("docker CLI unavailable: %v: %s", err, out)
	}
	t.Logf("socket: %s\nDiscover: %+v\ndocker ps:\n%s", src.Socket, ms, out)
	t.Logf("Match(tcp, 46, ::, 6379): %+v", Match(ms, "tcp", "46", "::", 6379))
	// Docker's CLI compacts consecutive ports into ranges; expand them for comparison.
	bindings := regexp.MustCompile(`(\[[^]]+\]|[0-9.]+):(\d+)(?:-(\d+))?->(\d+)(?:-(\d+))?/(tcp|udp|sctp)`)
	expected := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		name, ports, ok := strings.Cut(line, " ")
		if !ok {
			continue
		}
		for _, b := range bindings.FindAllStringSubmatch(ports, -1) {
			start, _ := strconv.Atoi(b[2])
			end := start
			if b[3] != "" {
				end, _ = strconv.Atoi(b[3])
			}
			private, _ := strconv.Atoi(b[4])
			for p := start; p <= end; p++ {
				expected[bindingKey(name, strings.Trim(b[1], "[]"), p, private+p-start, b[6])] = true
			}
		}
	}
	for _, m := range ms {
		key := bindingKey(m.Container.Name, m.HostIP, m.HostPort, m.ContainerPort, m.Proto)
		if !expected[key] {
			t.Errorf("mapping absent from docker ps: %+v", m)
		}
		delete(expected, key)
	}
	for key := range expected {
		t.Errorf("docker ps binding absent from Discover: %s", key)
	}
}

func bindingKey(name, ip string, host, container int, proto string) string {
	return name + "|" + ip + "|" + strconv.Itoa(host) + "|" + strconv.Itoa(container) + "|" + proto
}
