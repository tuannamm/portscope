package web

import (
	"context"
	"sync"
	"time"

	"github.com/tuannamm/portscope/internal/model"
)

type snapshot struct {
	Result    model.Result
	ScannedAt time.Time
	Duration  time.Duration
}

type flight struct {
	done chan struct{}
	snap *snapshot
	err  error
}

// scanCache coalesces concurrent scans into one (singleflight) and serves the
// last successful result for at most ttl. Failed scans are never cached.
type scanCache struct {
	scan func(context.Context) (model.Result, error)
	ttl  time.Duration
	now  func() time.Time

	mu       sync.Mutex
	snap     *snapshot
	inflight *flight
	gen      uint64 // bumped by invalidate; scans begun earlier are not cached
}

func normalize(r model.Result) model.Result {
	if r.Sockets == nil {
		r.Sockets = []model.Socket{}
	}
	if r.Warnings == nil {
		r.Warnings = []string{}
	}
	for i := range r.Sockets {
		if r.Sockets[i].Holders == nil {
			r.Sockets[i].Holders = []model.Holder{}
		}
	}
	return r
}

func (c *scanCache) get(ctx context.Context) (*snapshot, error) {
	c.mu.Lock()
	if c.snap != nil && c.now().Sub(c.snap.ScannedAt) < c.ttl {
		s := c.snap
		c.mu.Unlock()
		return s, nil
	}
	f := c.inflight
	if f == nil {
		f = &flight{done: make(chan struct{})}
		c.inflight = f
		go c.run(f, c.gen)
	}
	c.mu.Unlock()
	select {
	case <-f.done:
		return f.snap, f.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// run scans detached from any single request so one cancelled client cannot
// fail the shared scan.
func (c *scanCache) run(f *flight, gen uint64) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	start := c.now()
	res, err := c.scan(ctx)
	var snap *snapshot
	if err == nil {
		snap = &snapshot{Result: normalize(res), ScannedAt: start, Duration: c.now().Sub(start)}
	}
	c.mu.Lock()
	if snap != nil && gen == c.gen {
		c.snap = snap
	}
	if c.inflight == f {
		c.inflight = nil
	}
	c.mu.Unlock()
	f.snap, f.err = snap, err
	close(f.done)
}

// fresh performs an uncached scan (used before a kill).
func (c *scanCache) fresh(ctx context.Context) (model.Result, error) {
	return c.scan(ctx)
}

// invalidate drops the cached result and detaches any scan in progress, so the
// next request scans anew. Called after a signal is sent.
func (c *scanCache) invalidate() {
	c.mu.Lock()
	c.snap = nil
	c.inflight = nil
	c.gen++
	c.mu.Unlock()
}
