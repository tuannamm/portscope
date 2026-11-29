// Package web serves the PortScope dashboard and its JSON API on loopback.
package web

import (
	"context"
	"crypto/subtle"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tuannamm/portscope/internal/classify"
	"github.com/tuannamm/portscope/internal/docker"
	"github.com/tuannamm/portscope/internal/freeport"
	"github.com/tuannamm/portscope/internal/kill"
	"github.com/tuannamm/portscope/internal/model"
	"github.com/tuannamm/portscope/internal/scan"
)

//go:embed static
var embedded embed.FS

const (
	maxBody       = 4 << 10
	scanTTL       = time.Second
	refreshMinMS  = 1000
	contentPolicy = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
)

// Config configures a Server. Zero values select production defaults.
type Config struct {
	Token   string                                      // required bearer token
	Version string                                      // reported by /api/v1/meta
	Port    int                                         // listener port, used for Host/Origin checks
	Static  fs.FS                                       // defaults to the embedded static directory
	Scan    func(context.Context) (model.Result, error) // defaults to scan.Scan
	Sys     kill.Signaller                              // defaults to kill.System{}
	Docker  func(context.Context) docker.Status         // per-request /api/v1/meta probe; defaults to docker.Probe
	Bind    freeport.Binder                             // bind test for /api/v1/free; defaults to freeport.CanBind
	Logf    func(string, ...any)                        // optional diagnostics sink
	Now     func() time.Time                            // defaults to time.Now
}

// Server is the HTTP handler for the dashboard.
type Server struct {
	cfg     Config
	token   []byte
	static  fs.FS
	cache   *scanCache
	hosts   map[string]bool
	origins map[string]bool
	killMu  sync.Mutex
	meta    metaResponse
}

type metaResponse struct {
	EphemeralPorts classify.PortRange `json:"ephemeral_ports"`
	Version        string             `json:"version"`
	ServerPID      int                `json:"server_pid"`
	UID            int                `json:"uid"`
	User           string             `json:"user"`
	Home           string             `json:"home"`
	RefreshMinMS   int                `json:"refresh_min_ms"`
	Docker         docker.Status      `json:"docker"`
}

// New builds a Server. It panics on an empty token, which would disable auth.
func New(cfg Config) *Server {
	if cfg.Token == "" {
		panic("web: empty token")
	}
	if cfg.Scan == nil {
		cfg.Scan = scan.Scan
	}
	if cfg.Sys == nil {
		cfg.Sys = kill.System{}
	}
	if cfg.Docker == nil {
		cfg.Docker = docker.Probe
	}
	if cfg.Bind == nil {
		cfg.Bind = freeport.CanBind
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Version == "" {
		cfg.Version = "dev"
	}
	st := cfg.Static
	if st == nil {
		sub, err := fs.Sub(embedded, "static")
		if err != nil {
			panic(err)
		}
		st = sub
	}
	s := &Server{cfg: cfg, token: []byte(cfg.Token), static: st,
		cache:   &scanCache{scan: cfg.Scan, ttl: scanTTL, now: cfg.Now},
		hosts:   map[string]bool{},
		origins: map[string]bool{},
	}
	p := strconv.Itoa(cfg.Port)
	for _, h := range []string{"127.0.0.1", "localhost", "[::1]"} {
		s.hosts[h+":"+p] = true
		s.origins["http://"+h+":"+p] = true
	}
	name := os.Getenv("USER")
	if u, err := user.Current(); err == nil {
		name = u.Username
	}
	home, _ := os.UserHomeDir()
	s.meta = metaResponse{EphemeralPorts: classify.EphemeralPorts(), Version: cfg.Version, ServerPID: os.Getpid(), UID: os.Getuid(), User: name, Home: home, RefreshMinMS: refreshMinMS}
	return s
}

// Listen binds the loopback interface only. There is deliberately no address
// parameter.
func Listen(port int) (net.Listener, error) {
	if port < 0 || port > 65535 {
		return nil, fmt.Errorf("invalid port %d", port)
	}
	return net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
}

// Run serves on ln until ctx is cancelled, then shuts down gracefully. ln must
// be a loopback listener; cfg.Port is taken from it.
func Run(ctx context.Context, ln net.Listener, cfg Config) error {
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || !addr.IP.IsLoopback() {
		return fmt.Errorf("refusing to serve on non-loopback address %s", ln.Addr())
	}
	cfg.Port = addr.Port
	srv := &http.Server{
		Handler:           New(cfg),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.Serve(ln) }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdown); err != nil {
		srv.Close()
	}
	if err := <-errc; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

type apiError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		status, b = http.StatusInternalServerError, []byte(`{"error":{"code":"internal","message":"internal error"}}`)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(append(b, '\n'))
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]apiError{"error": {Code: code, Message: msg}})
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Content-Security-Policy", contentPolicy)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Frame-Options", "DENY")
	api := r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/")
	if api {
		h.Set("Cache-Control", "no-store")
	}
	if msg := s.originGate(r); msg != "" {
		writeError(w, http.StatusForbidden, "forbidden", msg)
		return
	}
	if !api {
		s.serveStatic(w, r)
		return
	}
	if !s.authorized(r) {
		w.Header().Set("WWW-Authenticate", `Bearer realm="portscope"`)
		writeError(w, http.StatusUnauthorized, "unauthorized", "missing or invalid token")
		return
	}
	s.route(w, r)
}

// originGate applies the DNS-rebinding and CSRF rules to every request. It
// returns a non-empty reason when the request must be refused with 403.
func (s *Server) originGate(r *http.Request) string {
	if !s.hosts[r.Host] {
		return "unexpected Host header"
	}
	origins := r.Header.Values("Origin")
	if len(origins) > 1 || (len(origins) == 1 && !s.origins[origins[0]]) {
		return "unexpected Origin header"
	}
	if r.Method == http.MethodPost && len(origins) == 0 {
		return "Origin header required"
	}
	for _, v := range r.Header.Values("Sec-Fetch-Site") {
		if v != "same-origin" && v != "none" {
			return "cross-site request refused"
		}
	}
	return ""
}

func (s *Server) authorized(r *http.Request) bool {
	const prefix = "Bearer "
	h := r.Header.Get("Authorization")
	if len(h) <= len(prefix) || !strings.EqualFold(h[:len(prefix)], prefix) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(h[len(prefix):]), s.token) == 1
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed; use "+allow)
}

func (s *Server) route(w http.ResponseWriter, r *http.Request) {
	p := r.URL.Path
	switch {
	case p == "/api/v1/meta":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, "GET")
			return
		}
		// Docker can start or stop while the UI is open, so probe on every request.
		m := s.meta
		m.Docker = s.cfg.Docker(r.Context())
		writeJSON(w, http.StatusOK, m)
	case p == "/api/v1/sockets":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, "GET")
			return
		}
		s.handleSockets(w, r, 0)
	case strings.HasPrefix(p, "/api/v1/ports/"):
		if r.Method != http.MethodGet {
			methodNotAllowed(w, "GET")
			return
		}
		raw := strings.TrimPrefix(p, "/api/v1/ports/")
		port, ok := parsePort(raw)
		if !ok {
			writeError(w, http.StatusBadRequest, "invalid_request", "port must be an integer from 1 to 65535")
			return
		}
		s.handleSockets(w, r, port)
	case p == "/api/v1/free":
		if r.Method != http.MethodGet {
			methodNotAllowed(w, "GET")
			return
		}
		s.handleFree(w, r)
	case p == "/api/v1/kill":
		if r.Method != http.MethodPost {
			methodNotAllowed(w, "POST")
			return
		}
		s.handleKill(w, r)
	default:
		writeError(w, http.StatusNotFound, "not_found", "no such endpoint")
	}
}

func parsePort(raw string) (int, bool) {
	if raw == "" || len(raw) > 5 {
		return 0, false
	}
	for _, c := range raw {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(raw)
	return n, err == nil && n >= 1 && n <= 65535
}

type socketsResponse struct {
	ScannedAt  time.Time      `json:"scanned_at"`
	DurationMS int64          `json:"duration_ms"`
	Warnings   []string       `json:"warnings"`
	Sockets    []model.Socket `json:"sockets"`
}

func (s *Server) handleSockets(w http.ResponseWriter, r *http.Request, port int) {
	snap, err := s.cache.get(r.Context())
	if err != nil {
		if r.Context().Err() == nil {
			s.cfg.Logf("scan failed: %v", err)
			writeError(w, http.StatusInternalServerError, "internal", "scan failed")
		}
		return
	}
	socks := snap.Result.Sockets
	if port != 0 {
		filtered := []model.Socket{}
		for _, k := range socks {
			if k.Port == port {
				filtered = append(filtered, k)
			}
		}
		if len(filtered) == 0 {
			writeError(w, http.StatusNotFound, "not_in_use", fmt.Sprintf("port %d is not in use", port))
			return
		}
		socks = filtered
	}
	writeJSON(w, http.StatusOK, socketsResponse{ScannedAt: snap.ScannedAt, DurationMS: snap.Duration.Milliseconds(), Warnings: snap.Result.Warnings, Sockets: socks})
}

func (s *Server) serveStatic(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		methodNotAllowed(w, "GET, HEAD")
		return
	}
	if _, err := fs.Stat(s.static, "index.html"); err != nil {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		fmt.Fprintln(w, "UI not built: static/index.html is missing")
		return
	}
	w.Header().Set("Cache-Control", "no-cache")
	http.FileServerFS(s.static).ServeHTTP(w, r)
}

// contentTypeJSON reports whether the request declares application/json.
func contentTypeJSON(r *http.Request) bool {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && mt == "application/json"
}
