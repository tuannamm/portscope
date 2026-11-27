package web

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"syscall"
	"time"

	"github.com/tuannamm/portscope/internal/action"
	"github.com/tuannamm/portscope/internal/model"
)

type killRequest struct {
	PID       *int    `json:"pid"`
	Start     *string `json:"start"`
	Port      *int    `json:"port"`
	Signal    string  `json:"signal"`
	TimeoutMS *int    `json:"timeout_ms"`
	DryRun    bool    `json:"dry_run"`
}

type killResponse struct {
	PID      int      `json:"pid"`
	Signal   string   `json:"signal"`
	DryRun   bool     `json:"dry_run"`
	Outcome  string   `json:"outcome"`
	Warnings []string `json:"warnings"`
	Message  string   `json:"message"`
}

func badRequest(w http.ResponseWriter, msg string) {
	writeError(w, http.StatusBadRequest, "invalid_request", msg)
}

func (s *Server) handleKill(w http.ResponseWriter, r *http.Request) {
	if !contentTypeJSON(r) {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
		return
	}
	if r.ContentLength > maxBody {
		writeError(w, http.StatusRequestEntityTooLarge, "too_large", "request body exceeds 4 KiB")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		badRequest(w, "could not read request body")
		return
	}
	if len(body) > maxBody {
		writeError(w, http.StatusRequestEntityTooLarge, "too_large", "request body exceeds 4 KiB")
		return
	}
	var req killRequest
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		badRequest(w, "invalid JSON body or unknown field")
		return
	}
	if _, err := dec.Token(); err != io.EOF {
		badRequest(w, "unexpected data after JSON body")
		return
	}
	if req.PID == nil || *req.PID < 1 {
		badRequest(w, "pid is required and must be a positive integer")
		return
	}
	if req.Start == nil {
		badRequest(w, "start is required (RFC 3339 time from the scan)")
		return
	}
	start, err := time.Parse(time.RFC3339Nano, *req.Start)
	if err != nil {
		badRequest(w, "start must be an RFC 3339 time")
		return
	}
	port := 0
	if req.Port != nil {
		if port = *req.Port; port < 1 || port > 65535 {
			badRequest(w, "port must be from 1 to 65535")
			return
		}
	}
	sig, sigName, wait := syscall.SIGTERM, "TERM", 3*time.Second
	switch req.Signal {
	case "", "TERM":
	case "KILL":
		sig, sigName, wait = syscall.SIGKILL, "KILL", time.Second
	default:
		badRequest(w, `signal must be "TERM" or "KILL"`)
		return
	}
	if req.TimeoutMS != nil {
		if *req.TimeoutMS < 1 || *req.TimeoutMS > 10000 {
			badRequest(w, "timeout_ms must be from 1 to 10000")
			return
		}
		if sig == syscall.SIGTERM {
			wait = time.Duration(*req.TimeoutMS) * time.Millisecond
		}
	}
	pid := *req.PID

	// Kill requests run one at a time.
	s.killMu.Lock()
	defer s.killMu.Unlock()

	var h model.Holder
	if port != 0 {
		res, err := s.cache.fresh(r.Context())
		if err != nil {
			if r.Context().Err() == nil {
				s.cfg.Logf("scan failed: %v", err)
				writeError(w, http.StatusInternalServerError, "internal", "scan failed")
			}
			return
		}
		hs, err := action.ResolvePort(res, port, pid, false)
		if err != nil {
			writeKillError(w, s, err, true)
			return
		}
		h = hs[0]
	} else {
		h = s.cfg.Sys.Lookup(pid)
	}
	if h.Start.Reason == "" && !h.Start.Value.Equal(start) {
		writeKillError(w, s, action.ErrIdentityChanged, false)
		return
	}
	ok, refused, warnings := action.Preflight(s.cfg.Sys, []model.Holder{h}, false)
	if len(refused) > 0 {
		writeKillError(w, s, refused[0].Err, false)
		return
	}
	if warnings == nil {
		warnings = []string{}
	}
	resp := killResponse{PID: pid, Signal: sigName, DryRun: req.DryRun, Warnings: warnings}
	if req.DryRun {
		resp.Outcome = "would_signal"
		resp.Message = fmt.Sprintf("PID %d would receive SIG%s", pid, sigName)
		writeJSON(w, http.StatusOK, resp)
		return
	}
	defer s.cache.invalidate()
	o := action.Terminate(r.Context(), s.cfg.Sys, ok[0], sig, wait, false)
	switch {
	case o.Err != nil && !o.Signalled:
		writeKillError(w, s, o.Err, false)
		return
	case o.Err != nil:
		return // client went away mid-wait; the signal was already sent
	case o.Exited:
		resp.Outcome = "exited"
		resp.Message = fmt.Sprintf("PID %d exited after SIG%s", pid, sigName)
	default:
		resp.Outcome = "still_running"
		resp.Message = fmt.Sprintf("PID %d still running after SIG%s", pid, sigName)
	}
	writeJSON(w, http.StatusOK, resp)
}

// writeKillError maps typed action errors to the API error table. When
// portCtx is set a missing port means the PID no longer holds it.
func writeKillError(w http.ResponseWriter, s *Server, err error, portCtx bool) {
	switch {
	case errors.Is(err, action.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, action.ErrIdentityChanged):
		writeError(w, http.StatusConflict, "identity_mismatch", "process start time differs from the one observed; the PID may have been reused")
	case errors.Is(err, action.ErrNotHolder), portCtx && errors.Is(err, action.ErrNotInUse):
		writeError(w, http.StatusConflict, "not_holder", "PID no longer holds the requested port")
	case errors.Is(err, action.ErrProtected):
		writeError(w, http.StatusUnprocessableEntity, "protected", err.Error()+" (the web UI never signals system processes; use the CLI)")
	case errors.Is(err, action.ErrPermission):
		writeError(w, http.StatusForbidden, "permission_denied", "operation not permitted: the process belongs to another user")
	default:
		s.cfg.Logf("kill failed: %v", err)
		writeError(w, http.StatusInternalServerError, "internal", "kill failed")
	}
}
