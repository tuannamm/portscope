package scan

import (
	"context"
	"fmt"
	"github.com/tuannamm/portscope/internal/classify"
	"github.com/tuannamm/portscope/internal/docker"
	"github.com/tuannamm/portscope/internal/hints"
	"github.com/tuannamm/portscope/internal/model"
	"github.com/tuannamm/portscope/internal/process"
	"os"
	"sort"
)

func key(r record) string { return fmt.Sprintf("%s|%s|%s|%d", r.Proto, r.Family, r.Address, r.Port) }
func merge(a, b []record) []model.Socket {
	rows := map[string]*model.Socket{}
	seen := map[string]bool{}
	for _, r := range append(a, b...) {
		k := key(r)
		s := rows[k]
		if s == nil {
			s = &model.Socket{Proto: r.Proto, Family: r.Family, Address: r.Address, Port: r.Port}
			rows[k] = s
		}
		pk := fmt.Sprintf("%s|%d", k, r.PID)
		if seen[pk] {
			continue
		}
		seen[pk] = true
		s.Holders = append(s.Holders, model.Holder{PID: r.PID, ReportedOnly: r.Reported})
	}
	out := make([]model.Socket, 0, len(rows))
	for _, s := range rows {
		sort.Slice(s.Holders, func(i, j int) bool { return s.Holders[i].PID < s.Holders[j].PID })
		out = append(out, *s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Port != out[j].Port {
			return out[i].Port < out[j].Port
		}
		if out[i].Proto != out[j].Proto {
			return out[i].Proto < out[j].Proto
		}
		return out[i].Address < out[j].Address
	})
	return out
}
func Scan(ctx context.Context) (model.Result, error) {
	if err := ctx.Err(); err != nil {
		return model.Result{}, err
	}
	type discovery struct {
		mappings []docker.Mapping
		err      error
	}
	result := make(chan discovery, 1)
	go func() { ms, _, err := docker.Discover(ctx); result <- discovery{ms, err} }()
	a, w := native()
	b, v := inventory(ctx)
	w = append(w, v...)
	if err := ctx.Err(); err != nil {
		return model.Result{}, err
	}
	s := merge(a, b)
	cache := map[int]model.Holder{}
	for i := range s {
		for j, h := range s[i].Holders {
			m, ok := cache[h.PID]
			if !ok {
				m = process.Lookup(h.PID)
				cache[h.PID] = m
			}
			m.ReportedOnly = h.ReportedOnly
			s[i].Holders[j] = m
		}
	}
	d := <-result
	if err := ctx.Err(); err != nil {
		return model.Result{}, err
	}
	backend := enrich(s, d.mappings)
	if backend && d.err != nil {
		w = append(w, "Docker is not reachable; container names are unavailable.")
	}
	for _, h := range cache {
		if h.Name.Reason != "" || h.Cwd.Reason != "" || h.Argv.Reason != "" {
			w = append(w, "Some process metadata is unavailable or restricted; see field reasons.")
			break
		}
	}
	classify.Annotate(s, uint32(os.Getuid()), classify.EphemeralPorts())
	return model.Result{Sockets: s, Warnings: w}, nil
}

// enrich attaches socket-specific hints and mappings only to verified backend holders.
func enrich(sockets []model.Socket, mappings []docker.Mapping) bool {
	backendSeen := false
	for i := range sockets {
		s := &sockets[i]
		backend := false
		for j := range s.Holders {
			h := &s.Holders[j]
			if h.Executable.Reason != "" {
				continue
			}
			h.Hints = hints.ForSocket(h.Executable.Value, s.Proto, s.Port)
			if docker.IsBackend(h.Executable.Value) {
				backend = true
				backendSeen = true
			}
		}
		if !backend {
			continue
		}
		for _, match := range docker.Deduplicate(docker.Match(mappings, s.Proto, s.Family, s.Address, s.Port)) {
			c := match.Mapping.Container
			id := c.ID
			if len(id) > 12 {
				id = id[:12]
			}
			s.Containers = append(s.Containers, model.Container{ID: id, Name: c.Name, Image: c.Image, ComposeProject: c.ComposeProject, ComposeService: c.ComposeService, ContainerPort: match.Mapping.ContainerPort, Exact: match.Exact})
		}
	}
	return backendSeen
}
