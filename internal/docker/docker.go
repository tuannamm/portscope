// Package docker discovers host ports published by running Docker containers.
package docker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var (
	// ErrUnavailable indicates that the Docker Engine could not be reached.
	ErrUnavailable = errors.New("docker unavailable")
	// ErrUnsupportedHost indicates that DOCKER_HOST is not a unix socket URL.
	ErrUnsupportedHost = errors.New("unsupported DOCKER_HOST")
	// ErrResponse indicates an invalid, oversized, or unsuccessful Engine response.
	ErrResponse = errors.New("invalid docker response")
)

const maxResponse = 8 << 20

type Container struct{ ID, Name, Image, ComposeProject, ComposeService string }
type Mapping struct {
	Proto, HostIP           string
	HostPort, ContainerPort int
	Container               Container
}

// Source identifies the Engine socket selected for discovery.
type Source struct{ Socket string }

// Status reports whether an Engine is reachable and the selected socket.
type Status struct {
	Available bool   `json:"available"`
	Socket    string `json:"socket,omitempty"`
	Error     string `json:"error,omitempty"`
}

// Probe uses the same discovery and shared one-second deadline as Discover.
func Probe(ctx context.Context) Status {
	_, source, err := Discover(ctx)
	if err != nil {
		return Status{Error: err.Error()}
	}
	return Status{Available: true, Socket: source.Socket}
}

type engineContainer struct {
	ID     string            `json:"Id"`
	Names  []string          `json:"Names"`
	Image  string            `json:"Image"`
	State  string            `json:"State"`
	Labels map[string]string `json:"Labels"`
	Ports  []struct {
		IP          string `json:"IP"`
		PrivatePort int    `json:"PrivatePort"`
		PublicPort  int    `json:"PublicPort"`
		Type        string `json:"Type"`
	} `json:"Ports"`
}

func socketCandidates(host, home string) ([]string, error) {
	if host != "" {
		u, err := url.Parse(host)
		if err != nil || u.Scheme != "unix" || u.Host != "" || u.Path == "" || !filepath.IsAbs(u.Path) || u.RawQuery != "" || u.Fragment != "" {
			return nil, fmt.Errorf("%w: %q (expected unix:///absolute/path)", ErrUnsupportedHost, host)
		}
		return []string{u.Path}, nil
	}
	var paths []string
	if home != "" {
		paths = append(paths, filepath.Join(home, ".docker/run/docker.sock"), filepath.Join(home, ".orbstack/run/docker.sock"), filepath.Join(home, ".colima/default/docker.sock"), filepath.Join(home, ".rd/docker.sock"))
	}
	return append(paths, "/var/run/docker.sock"), nil
}

// Discover queries the first reachable Engine socket. The entire operation has a
// one-second deadline, or the caller's earlier deadline. Source identifies the
// socket used, including on a response error.
func Discover(ctx context.Context) ([]Mapping, Source, error) {
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	home, _ := os.UserHomeDir()
	paths, err := socketCandidates(os.Getenv("DOCKER_HOST"), home)
	if err != nil {
		return nil, Source{}, err
	}
	return discoverCandidates(ctx, paths)
}

// socketAttemptsError adds fallback context while retaining the original error chain.
type socketAttemptsError struct {
	paths []string
	last  error
}

func (e *socketAttemptsError) Error() string {
	return fmt.Sprintf("%s: no reachable socket (tried: %s); last error: %s", ErrUnavailable, strings.Join(e.paths, ", "), strings.TrimPrefix(e.last.Error(), ErrUnavailable.Error()+": "))
}
func (e *socketAttemptsError) Unwrap() error { return e.last }

func discoverCandidates(ctx context.Context, paths []string) ([]Mapping, Source, error) {
	var last error
	var tried []string
	for _, path := range paths {
		tried = append(tried, path)
		ms, err := discoverSocket(ctx, path)
		if err == nil {
			return ms, Source{Socket: path}, nil
		}
		if !errors.Is(err, ErrUnavailable) {
			return nil, Source{Socket: path}, err
		}
		last = err
		if ctx.Err() != nil {
			break
		}
	}
	if len(tried) == 1 {
		return nil, Source{}, last
	}
	return nil, Source{}, &socketAttemptsError{paths: tried, last: last}
}

func discoverSocket(ctx context.Context, path string) ([]Mapping, error) {
	transport := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", path)
	}}
	defer transport.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker/containers/json", nil)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	resp, err := (&http.Client{Transport: transport}).Do(req)
	if err != nil {
		return nil, fmt.Errorf("%w: socket %s: %w", ErrUnavailable, path, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: HTTP %s", ErrResponse, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if len(data) > maxResponse {
		return nil, fmt.Errorf("%w: exceeds %d bytes", ErrResponse, maxResponse)
	}
	var containers []engineContainer
	if err := json.Unmarshal(data, &containers); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrResponse, err)
	}
	var ms []Mapping
	for _, c := range containers {
		name := ""
		if len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		container := Container{ID: c.ID, Name: name, Image: c.Image, ComposeProject: c.Labels["com.docker.compose.project"], ComposeService: c.Labels["com.docker.compose.service"]}
		for _, p := range c.Ports {
			if p.PublicPort != 0 && p.IP != "" {
				ms = append(ms, Mapping{Proto: p.Type, HostIP: p.IP, HostPort: p.PublicPort, ContainerPort: p.PrivatePort, Container: container})
			}
		}
	}
	return ms, nil
}

// MatchResult identifies a mapping and whether its address exactly matched the
// scanner socket. A non-exact result is inferred from a scanner wildcard.
type MatchResult struct {
	Mapping Mapping
	Exact   bool
}

// Match returns exact address matches first, or inferred wildcard coverage when
// there are no exact matches. Callers MUST apply it only to sockets whose holder
// is a Docker port-forwarding backend; address and port alone do not prove ownership.
// family is "4", "6", or "46"; "46" lets an IPv6 wildcard cover IPv4 too.
func Match(ms []Mapping, proto, family, address string, port int) []MatchResult {
	scan, err := netip.ParseAddr(address)
	if err != nil {
		return nil
	}
	scan = scan.Unmap()
	if scan.Is4() && family != "4" && family != "46" || scan.Is6() && family != "6" && family != "46" {
		return nil
	}
	var exact, inferred []MatchResult
	for _, m := range ms {
		if m.Proto != proto || m.HostPort != port {
			continue
		}
		ip, err := netip.ParseAddr(m.HostIP)
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		if scan == ip {
			exact = append(exact, MatchResult{Mapping: m, Exact: true})
			continue
		}
		if scan.IsUnspecified() && (scan.Is4() == ip.Is4() || scan.Is6() && family == "46" && ip.Is4()) {
			inferred = append(inferred, MatchResult{Mapping: m})
		}
	}
	if len(exact) > 0 {
		return exact
	}
	return inferred
}

// Deduplicate returns one result per container ID, retaining the first result,
// except that an exact result takes precedence over an inferred one. Results
// without an ID are retained because their identity cannot be established.
func Deduplicate(results []MatchResult) []MatchResult {
	var out []MatchResult
	seen := make(map[string]int)
	for _, r := range results {
		id := r.Mapping.Container.ID
		if id == "" {
			out = append(out, r)
			continue
		}
		if i, ok := seen[id]; ok {
			if r.Exact && !out[i].Exact {
				out[i] = r
			}
			continue
		}
		seen[id] = len(out)
		out = append(out, r)
	}
	return out
}

// IsBackend recognizes known port-forwarding executable basenames. This is a
// heuristic, not proof of ownership; callers should use the executable path.
// com.docker.backend was verified on this Mac. UNVERIFIED locally: vpnkit-bridge,
// OrbStack, OrbStack Helper, rancher-desktop, lima-hostagent, limactl and colima.
// Generic ssh is deliberately excluded: it also serves unrelated connections.
func IsBackend(executable string) bool {
	switch filepath.Base(executable) {
	case "com.docker.backend", "vpnkit-bridge", "OrbStack", "OrbStack Helper", "rancher-desktop", "lima-hostagent", "limactl", "colima":
		return true
	}
	return false
}
