package web

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/tuannamm/portscope/internal/freeport"
)

// queryInt parses an optional strict decimal parameter (digits only, once).
func queryInt(vals []string, def int) (int, bool) {
	if len(vals) == 0 {
		return def, true
	}
	if len(vals) != 1 || vals[0] == "" || len(vals[0]) > 6 {
		return 0, false
	}
	for _, c := range vals[0] {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(vals[0])
	return n, err == nil
}

// handleFree implements GET /api/v1/free?start=3000&count=1&proto=tcp. Its
// only side effect is binding candidate ports and closing them immediately.
func (s *Server) handleFree(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	for k := range q {
		if k != "start" && k != "count" && k != "proto" {
			badRequest(w, "unknown parameter "+strconv.Quote(k))
			return
		}
	}
	opt := freeport.Options{Proto: "tcp"}
	var ok bool
	if opt.Start, ok = queryInt(q["start"], freeport.DefaultStart); !ok {
		badRequest(w, "start must be an integer from 1 to 65535")
		return
	}
	if opt.Count, ok = queryInt(q["count"], freeport.DefaultCount); !ok {
		badRequest(w, "count must be an integer from 1 to 20")
		return
	}
	if v := q["proto"]; len(v) > 1 {
		badRequest(w, `proto must be "tcp" or "udp"`)
		return
	} else if len(v) == 1 {
		opt.Proto = v[0]
	}
	if err := opt.Validate(); err != nil {
		badRequest(w, err.Error())
		return
	}
	snap, err := s.cache.get(r.Context())
	if err != nil {
		if r.Context().Err() == nil {
			s.cfg.Logf("scan failed: %v", err)
			writeError(w, http.StatusInternalServerError, "internal", "scan failed")
		}
		return
	}
	res, err := freeport.Find(r.Context(), snap.Result, opt, s.cfg.Bind)
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, res)
	case errors.Is(err, freeport.ErrNoneFree):
		writeJSON(w, http.StatusNotFound, struct {
			Error   apiError `json:"error"`
			Proto   string   `json:"proto"`
			Start   int      `json:"start"`
			Ports   []int    `json:"ports"`
			Checked int      `json:"checked"`
			Note    string   `json:"note"`
		}{apiError{"none_free", "not enough free ports found within the search limit"}, res.Proto, res.Start, res.Ports, res.Checked, res.Note})
	default:
		if r.Context().Err() == nil {
			writeError(w, http.StatusInternalServerError, "internal", "free-port search failed")
		}
	}
}
