package scan

import (
	"context"
	"fmt"
	"github.com/tuannamm/portscope/internal/model"
	"github.com/tuannamm/portscope/internal/process"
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
	for _, h := range cache {
		if h.Name.Reason != "" || h.Cwd.Reason != "" || h.Argv.Reason != "" {
			w = append(w, "Some process metadata is unavailable or restricted; see field reasons.")
			break
		}
	}
	return model.Result{Sockets: s, Warnings: w}, nil
}
