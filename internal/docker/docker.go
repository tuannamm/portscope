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
		paths = append(paths, filepath.Join(home, ".docker/run/docker.sock"), filepath.Join(home, ".orbstack/run/docker.sock"), filepath.Join(home, ".colima/default/docker.sock"))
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
	var last error
	for _, path := range paths {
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
	return nil, Source{}, fmt.Errorf("%w: %w", ErrUnavailable, last)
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

// Match returns mappings compatible with a scanner socket. family is "4", "6",
// or "46"; in particular, "46" makes the IPv6 wildcard cover IPv4 too.
// A wildcard on either side covers addresses in its own family.
func Match(ms []Mapping, proto, family, address string, port int) []Mapping {
	scan, err := netip.ParseAddr(address)
	if err != nil {
		return nil
	}
	scan = scan.Unmap()
	var out []Mapping
	for _, m := range ms {
		if m.Proto != proto || m.HostPort != port {
			continue
		}
		ip, err := netip.ParseAddr(m.HostIP)
		if err != nil {
			continue
		}
		ip = ip.Unmap()
		if scan.Is4() && family != "4" && family != "46" || scan.Is6() && family != "6" && family != "46" {
			continue
		}
		if scan.Is4() == ip.Is4() {
			if scan == ip || scan.IsUnspecified() || ip.IsUnspecified() {
				out = append(out, m)
			}
		} else if scan.Is6() && scan.IsUnspecified() && family == "46" && ip.Is4() {
			out = append(out, m)
		}
	}
	return out
}
