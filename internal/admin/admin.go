// Package admin serves the optional HTTP API, Prometheus metrics and web UI.
package admin

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"socksgate/internal/redirect"
	"socksgate/internal/socks"
	"socksgate/internal/upstream"
)

//go:embed ui/index.html
var uiIndex []byte

//go:embed ui/docs.html
var docsHTML []byte

//go:embed ui/documentation.html
var documentationHTML []byte

//go:embed ui/swagger/swagger-ui.css
var swaggerCSS []byte

//go:embed ui/swagger/swagger-ui-bundle.js
var swaggerJS []byte

//go:embed openapi.yaml
var openAPISpec []byte

// Runtime is implemented by the gateway.
type Runtime interface {
	Status() Status
	Upstreams() []upstream.Snapshot
	Flows(limit int, filter redirect.FlowFilter) ([]redirect.Flow, bool, error)
	PacketEvents(limit int) []redirect.PacketEvent
	Ready() bool
	ConfigDocument() (ConfigDocument, error)
	ValidateConfig(yaml []byte) error
	UpdateConfig(yaml []byte, persist bool, revision string) (UpdateResult, error)
	TestUpstream(name string) error
}

// Status is the complete runtime state exposed by the API.
type Status struct {
	Version       string              `json:"version"`
	UptimeSeconds float64             `json:"uptime_seconds"`
	Strategy      string              `json:"strategy,omitempty"`
	RouteGroups   []string            `json:"route_groups,omitempty"`
	Interface     string              `json:"interface,omitempty"`
	InterceptAddr string              `json:"intercept_addr,omitempty"`
	Upstreams     []upstream.Snapshot `json:"upstreams"`
	Socks         socks.Snapshot      `json:"socks"`
	Process       ProcessStats        `json:"process"`
	EBPF          *EBPFStats          `json:"ebpf,omitempty"`
}

// MonitorStatus is a compact, stable snapshot for monitoring systems. It is
// served by /api/v1/monitor and is available to read-only tokens.
type MonitorStatus struct {
	Ready         bool            `json:"ready"`
	Version       string          `json:"version"`
	UptimeSeconds float64         `json:"uptime_seconds"`
	Upstreams     UpstreamSummary `json:"upstreams"`
	Socks         socks.Snapshot  `json:"socks"`
	Process       ProcessStats    `json:"process"`
	EBPF          *EBPFStats      `json:"ebpf,omitempty"`
}

// UpstreamSummary aggregates upstream health.
type UpstreamSummary struct {
	Total   int `json:"total"`
	Healthy int `json:"healthy"`
	Down    int `json:"down"`
}

// ProcessStats is the live CPU, memory and thread usage of socksgate.
// CoreStats is the busy percentage of one CPU.
type CoreStats struct {
	CPU     int     `json:"cpu"`
	Percent float64 `json:"percent"`
}

type ProcessStats struct {
	CPUs             int         `json:"cpus"`
	Cores            []CoreStats `json:"cores,omitempty"`
	CPUPercent       float64     `json:"cpu_percent"`
	RSSBytes         uint64      `json:"rss_bytes"`
	MemoryLimitBytes uint64      `json:"memory_limit_bytes"`
	GoHeapBytes      uint64      `json:"go_heap_bytes"`
	Threads          int         `json:"threads"`
	Goroutines       int         `json:"goroutines"`
	Load1            float64     `json:"load1"`
	Load5            float64     `json:"load5"`
	Load15           float64     `json:"load15"`
}

// EBPFStats mirrors the packet counters of the redirect programs.
type EBPFStats struct {
	IngressPackets    uint64 `json:"ingress_packets"`
	RedirectedPackets uint64 `json:"redirected_packets"`
	EgressPackets     uint64 `json:"egress_packets"`
	NewFlows          uint64 `json:"new_flows"`
	UDPDropped        uint64 `json:"udp_dropped"`
	UDPPassedBytes    uint64 `json:"udp_passed_bytes"`
	UDPDroppedBytes   uint64 `json:"udp_dropped_bytes"`
	IPv6Bytes         uint64 `json:"ipv6_bytes"`
	OtherBytes        uint64 `json:"other_bytes"`
	ICMPBytes         uint64 `json:"icmp_bytes"`
	ICMPTunneled      uint64 `json:"icmp_tunneled"`
	ICMPDropped       uint64 `json:"icmp_dropped"`
}

// ConfigDocument is the YAML configuration with secrets redacted.
type ConfigDocument struct {
	Path string `json:"path"`
	YAML string `json:"yaml"`
	// Revision identifies the document; send it back on update to detect
	// concurrent changes.
	Revision string `json:"revision"`
}

// ErrConfigConflict means the submitted document was based on an outdated
// revision.
var ErrConfigConflict = errors.New("configuration changed on the server; reload before saving")

// UpdateResult reports what happened after a configuration change.
type UpdateResult struct {
	Saved           bool     `json:"saved"`
	Revision        string   `json:"revision,omitempty"`
	Applied         []string `json:"applied"`
	RestartRequired []string `json:"restart_required"`
}

// Settings holds admin values that can change at runtime.
type Settings struct {
	mu       sync.RWMutex
	token    string
	readonly string
	gui      bool
}

// NewSettings creates live admin settings.
func NewSettings(token, readonly string, gui bool) *Settings {
	s := &Settings{}
	s.Set(token, readonly, gui)
	return s
}

// Get returns the current values.
func (s *Settings) Get() (token, readonly string, gui bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.token, s.readonly, s.gui
}

// Set replaces the current values.
func (s *Settings) Set(token, readonly string, gui bool) {
	s.mu.Lock()
	s.token, s.readonly, s.gui = token, readonly, gui
	s.mu.Unlock()
}

// Deps are the admin server dependencies.
type Deps struct {
	Runtime Runtime
	// Token authenticates every endpoint, including configuration writes.
	Token string
	// ReadonlyToken only authenticates the read-only monitoring endpoints.
	ReadonlyToken string
	GUI           bool
	// Settings overrides Token, ReadonlyToken and GUI when set, so they can
	// change at runtime.
	Settings *Settings
	// TLSCert and TLSKey enable HTTPS when both are set.
	TLSCert string
	TLSKey  string
	// SelfSigned generates a certificate when no cert/key is set.
	SelfSigned bool
	// SelfSignedDir persists that certificate (empty = in-memory only).
	SelfSignedDir string
}

// Server is the admin HTTP server.
type Server struct {
	deps    Deps
	mux     *http.ServeMux
	handler http.Handler
}

// New builds the admin handler.
func New(deps Deps) *Server {
	s := &Server{deps: deps, mux: http.NewServeMux()}

	s.mux.HandleFunc("/healthz", s.handleHealthz)
	s.mux.HandleFunc("/readyz", s.handleReadyz)
	s.mux.HandleFunc("/api/v1/status", s.authRead(s.handleStatus))
	s.mux.HandleFunc("/api/v1/upstreams", s.authRead(s.handleUpstreams))
	s.mux.HandleFunc("/api/v1/upstreams/test", s.auth(s.handleTestUpstream))
	s.mux.HandleFunc("/api/v1/flows", s.authRead(s.handleFlows))
	s.mux.HandleFunc("/api/v1/udp-events", s.authRead(s.handleUDPEvents))
	s.mux.HandleFunc("/api/v1/monitor", s.authRead(s.handleMonitor))
	s.mux.HandleFunc("/api/v1/config", s.auth(s.handleConfig))
	s.mux.HandleFunc("/api/v1/config/validate", s.auth(s.handleValidateConfig))
	s.mux.HandleFunc("/api/openapi.yaml", s.handleOpenAPI)
	s.mux.HandleFunc("/api/docs", s.handleDocs)
	s.mux.HandleFunc("/api/swagger/swagger-ui.css", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(swaggerCSS)
	})
	s.mux.HandleFunc("/api/swagger/swagger-ui-bundle.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=86400")
		w.Write(swaggerJS)
	})
	s.mux.HandleFunc("/docs", s.handleDocumentation)
	s.mux.HandleFunc("/metrics", s.authRead(s.handleMetrics))
	s.mux.HandleFunc("/", s.handleIndex)
	s.handler = securityHeaders(newRateLimiter(50, 100).middleware(s.mux))
	return s
}

// securityHeaders applies conservative browser hardening headers.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		// Default for API/JSON responses; the GUI and Swagger pages set
		// their own policy below.
		w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
		next.ServeHTTP(w, r)
	})
}

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler { return s.handler }

// Serve runs the admin listener until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	// #nosec G118 -- the request context is cancelled while the server
	// drains, so shutdown needs a fresh context.
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			slog.Debug("admin shutdown", "error", err)
		}
	}()
	var err error
	switch {
	case s.deps.TLSCert != "" && s.deps.TLSKey != "":
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12}
		err = srv.ServeTLS(ln, s.deps.TLSCert, s.deps.TLSKey)
	case s.deps.SelfSigned:
		cert, certErr := selfSignedCert(s.deps.SelfSignedDir)
		if certErr != nil {
			return fmt.Errorf("generate self-signed certificate: %w", certErr)
		}
		slog.Warn("admin API uses a self-signed certificate; browsers will warn",
			"addr", ln.Addr().String(), "hint", "set admin.tls_cert/admin.tls_key or admin.tls: false")
		srv.TLSConfig = &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}}
		err = srv.ServeTLS(ln, "", "")
	default:
		err = srv.Serve(ln)
	}
	if err == http.ErrServerClosed {
		return nil
	}
	return err
}

// auth requires the main bearer token. When no token is configured the
// endpoint is open (the caller restricts that to loopback addresses).
func (s *Server) auth(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.tokenMatches(r, false) {
			unauthorized(w)
			return
		}
		h(w, r)
	}
}

// authRead accepts the main token or, when configured, the read-only token.
func (s *Server) authRead(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.tokenMatches(r, true) {
			unauthorized(w)
			return
		}
		h(w, r)
	}
}

// tokenMatches reports whether the request carries a valid bearer token.
// With allowReadonly, the read-only token is accepted as well.
func (s *Server) tokenMatches(r *http.Request, allowReadonly bool) bool {
	token, readonly, _ := s.settings()
	if token == "" {
		return true // authentication disabled
	}
	const prefix = "Bearer "
	header := r.Header.Get("Authorization")
	if !strings.HasPrefix(header, prefix) {
		return false
	}
	got := header[len(prefix):]
	if tokenEqual(got, token) {
		return true
	}
	return allowReadonly && readonly != "" && tokenEqual(got, readonly)
}

// tokenEqual compares two tokens in constant time, independent of length.
func tokenEqual(got, want string) bool {
	g := sha256.Sum256([]byte(got))
	w := sha256.Sum256([]byte(want))
	return subtle.ConstantTimeCompare(g[:], w[:]) == 1
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="socksgate"`)
	http.Error(w, "unauthorized", http.StatusUnauthorized)
}

func (s *Server) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintln(w, "ok")
}

func (s *Server) handleReadyz(w http.ResponseWriter, _ *http.Request) {
	if s.deps.Runtime != nil && !s.deps.Runtime.Ready() {
		http.Error(w, "no healthy upstream", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	fmt.Fprintln(w, "ready")
}

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, s.deps.Runtime.Status())
}

func (s *Server) handleUpstreams(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, s.deps.Runtime.Upstreams())
}

// handleMonitor serves a compact snapshot for monitoring systems.
func (s *Server) handleMonitor(w http.ResponseWriter, _ *http.Request) {
	st := s.deps.Runtime.Status()
	healthy := 0
	for _, u := range st.Upstreams {
		if u.Healthy {
			healthy++
		}
	}
	writeJSON(w, MonitorStatus{
		Ready:         s.deps.Runtime.Ready(),
		Version:       st.Version,
		UptimeSeconds: st.UptimeSeconds,
		Upstreams: UpstreamSummary{
			Total:   len(st.Upstreams),
			Healthy: healthy,
			Down:    len(st.Upstreams) - healthy,
		},
		Socks:   st.Socks,
		Process: st.Process,
		EBPF:    st.EBPF,
	})
}

func (s *Server) handleUDPEvents(w http.ResponseWriter, r *http.Request) {
	limit := 50
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 256 {
			limit = n
		}
	}
	writeJSON(w, s.deps.Runtime.PacketEvents(limit))
}

type flowsResponse struct {
	Flows     []redirect.Flow `json:"flows"`
	Truncated bool            `json:"truncated"`
}

func (s *Server) handleTestUpstream(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if req.Name == "" {
		http.Error(w, "name is required", http.StatusBadRequest)
		return
	}
	if err := s.deps.Runtime.TestUpstream(req.Name); err != nil {
		writeJSONStatus(w, http.StatusBadGateway, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, map[string]any{"ok": true, "name": req.Name})
}

func (s *Server) handleFlows(w http.ResponseWriter, r *http.Request) {
	limit := 256
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 4096 {
			limit = n
		}
	}
	filter, err := parseFlowFilter(r)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	flows, truncated, err := s.deps.Runtime.Flows(limit, filter)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	writeJSON(w, flowsResponse{Flows: flows, Truncated: truncated})
}

func parseFlowFilter(r *http.Request) (redirect.FlowFilter, error) {
	var f redirect.FlowFilter
	q := r.URL.Query()

	if v := q.Get("src"); v != "" {
		ip, network, port, err := parseAddrFilter(v)
		if err != nil {
			return f, fmt.Errorf("src: %w", err)
		}
		f.Source, f.SourceNet, f.SourcePort = ip, network, port
	}
	if v := q.Get("dst"); v != "" {
		ip, network, port, err := parseAddrFilter(v)
		if err != nil {
			return f, fmt.Errorf("dst: %w", err)
		}
		f.Dest, f.DestNet, f.DestPort = ip, network, port
	}
	f.Upstream = q.Get("upstream")
	f.Domain = q.Get("domain")
	f.Group = q.Get("group")
	return f, nil
}

// parseAddrFilter accepts "IP", "IP:port" or "CIDR".
func parseAddrFilter(s string) (net.IP, *net.IPNet, uint16, error) {
	if strings.Contains(s, "/") {
		_, network, err := net.ParseCIDR(s)
		if err != nil {
			return nil, nil, 0, err
		}
		return nil, network, 0, nil
	}
	if host, portStr, err := net.SplitHostPort(s); err == nil {
		ip := net.ParseIP(host)
		if ip == nil {
			return nil, nil, 0, fmt.Errorf("invalid IP %q", host)
		}
		port, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil {
			return nil, nil, 0, fmt.Errorf("invalid port %q", portStr)
		}
		return ip, nil, uint16(port), nil
	}
	ip := net.ParseIP(s)
	if ip == nil {
		return nil, nil, 0, fmt.Errorf("expected IP, IP:port or CIDR")
	}
	return ip, nil, 0, nil
}

func (s *Server) handleConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		doc, err := s.deps.Runtime.ConfigDocument()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, doc)
	case http.MethodPut:
		var req struct {
			YAML     string `json:"yaml"`
			Persist  bool   `json:"persist"`
			Revision string `json:"revision"`
		}
		if err := decodeJSON(w, r, &req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		res, err := s.deps.Runtime.UpdateConfig([]byte(req.YAML), req.Persist, req.Revision)
		if err != nil {
			code := http.StatusBadRequest
			if errors.Is(err, ErrConfigConflict) {
				code = http.StatusConflict
			}
			writeJSONStatus(w, code, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, res)
	default:
		w.Header().Set("Allow", "GET, PUT")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (s *Server) handleValidateConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		YAML string `json:"yaml"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if err := s.deps.Runtime.ValidateConfig([]byte(req.YAML)); err != nil {
		writeJSONStatus(w, http.StatusBadRequest, map[string]any{"valid": false, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]any{"valid": true})
}

func (s *Server) handleOpenAPI(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(openAPISpec)
}

func (s *Server) handleDocs(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
	w.Write(docsHTML)
}

func (s *Server) handleDocumentation(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; frame-ancestors 'none'")
	w.Write(documentationHTML)
}

func (s *Server) settings() (token, readonly string, gui bool) {
	if s.deps.Settings != nil {
		return s.deps.Settings.Get()
	}
	return s.deps.Token, s.deps.ReadonlyToken, s.deps.GUI
}

func (s *Server) gui() bool {
	_, _, gui := s.settings()
	return gui
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	if !s.gui() {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintln(w, "socksgate API: /api/v1/status, /api/v1/monitor, /metrics, /api/openapi.yaml, /api/docs")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	w.Write(uiIndex)
}

func decodeJSON(w http.ResponseWriter, r *http.Request, v any) error {
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		return fmt.Errorf("content type must be application/json")
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	return dec.Decode(v)
}

func writeJSON(w http.ResponseWriter, v any) {
	writeJSONStatus(w, http.StatusOK, v)
}

func writeJSONStatus(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		slog.Debug("write JSON response", "error", err)
	}
}

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	st := s.deps.Runtime.Status()
	var b strings.Builder

	fmt.Fprintf(&b, "# HELP socksgate_uptime_seconds Process uptime.\n# TYPE socksgate_uptime_seconds gauge\nsocksgate_uptime_seconds %.3f\n", st.UptimeSeconds)

	b.WriteString("# HELP socksgate_process_cpu_percent Process CPU usage in percent of one core.\n# TYPE socksgate_process_cpu_percent gauge\n")
	fmt.Fprintf(&b, "socksgate_process_cpu_percent %.2f\n", st.Process.CPUPercent)
	b.WriteString("# HELP socksgate_process_resident_memory_bytes Resident set size.\n# TYPE socksgate_process_resident_memory_bytes gauge\n")
	fmt.Fprintf(&b, "socksgate_process_resident_memory_bytes %d\n", st.Process.RSSBytes)
	b.WriteString("# HELP socksgate_memory_limit_bytes Detected memory limit.\n# TYPE socksgate_memory_limit_bytes gauge\n")
	fmt.Fprintf(&b, "socksgate_memory_limit_bytes %d\n", st.Process.MemoryLimitBytes)
	b.WriteString("# HELP socksgate_go_heap_bytes Go heap objects.\n# TYPE socksgate_go_heap_bytes gauge\n")
	fmt.Fprintf(&b, "socksgate_go_heap_bytes %d\n", st.Process.GoHeapBytes)
	b.WriteString("# HELP socksgate_process_threads OS threads.\n# TYPE socksgate_process_threads gauge\n")
	fmt.Fprintf(&b, "socksgate_process_threads %d\n", st.Process.Threads)
	b.WriteString("# HELP socksgate_process_goroutines Live goroutines.\n# TYPE socksgate_process_goroutines gauge\n")
	fmt.Fprintf(&b, "socksgate_process_goroutines %d\n", st.Process.Goroutines)
	b.WriteString("# HELP socksgate_load_average Host load average.\n# TYPE socksgate_load_average gauge\n")
	fmt.Fprintf(&b, "socksgate_load_average{window=\"1m\"} %.2f\n", st.Process.Load1)
	fmt.Fprintf(&b, "socksgate_load_average{window=\"5m\"} %.2f\n", st.Process.Load5)
	fmt.Fprintf(&b, "socksgate_load_average{window=\"15m\"} %.2f\n", st.Process.Load15)

	b.WriteString("# HELP socksgate_upstream_healthy Whether an upstream is currently healthy.\n# TYPE socksgate_upstream_healthy gauge\n")
	b.WriteString("# HELP socksgate_upstream_latency_seconds Smoothed probe latency.\n# TYPE socksgate_upstream_latency_seconds gauge\n")
	b.WriteString("# HELP socksgate_upstream_checks_total Health probe results.\n# TYPE socksgate_upstream_checks_total counter\n")
	b.WriteString("# HELP socksgate_upstream_dials_total Upstream data connection attempts.\n# TYPE socksgate_upstream_dials_total counter\n")
	b.WriteString("# HELP socksgate_upstream_bytes_total Relayed bytes per upstream and direction.\n# TYPE socksgate_upstream_bytes_total counter\n")
	for _, u := range st.Upstreams {
		healthy := 0
		if u.Healthy {
			healthy = 1
		}
		fmt.Fprintf(&b, "socksgate_upstream_healthy{name=\"%s\",kind=\"%s\",server=\"%s\"} %d\n", escape(u.Name), escape(u.Kind), escape(u.Server), healthy)
		fmt.Fprintf(&b, "socksgate_upstream_latency_seconds{name=\"%s\"} %.6f\n", escape(u.Name), u.LatencyMS/1000)
		fmt.Fprintf(&b, "socksgate_upstream_checks_total{name=\"%s\",result=\"ok\"} %d\n", escape(u.Name), u.ChecksOK)
		fmt.Fprintf(&b, "socksgate_upstream_checks_total{name=\"%s\",result=\"error\"} %d\n", escape(u.Name), u.ChecksFail)
		fmt.Fprintf(&b, "socksgate_upstream_dials_total{name=\"%s\",result=\"ok\"} %d\n", escape(u.Name), u.Dials)
		fmt.Fprintf(&b, "socksgate_upstream_dials_total{name=\"%s\",result=\"error\"} %d\n", escape(u.Name), u.DialFailure)
		fmt.Fprintf(&b, "socksgate_upstream_bytes_total{name=\"%s\",direction=\"up\"} %d\n", escape(u.Name), u.BytesUp)
		fmt.Fprintf(&b, "socksgate_upstream_bytes_total{name=\"%s\",direction=\"down\"} %d\n", escape(u.Name), u.BytesDown)
	}

	b.WriteString("# HELP socksgate_connections_total Accepted client connections.\n# TYPE socksgate_connections_total counter\n")
	fmt.Fprintf(&b, "socksgate_connections_total %d\n", st.Socks.Accepted)
	b.WriteString("# HELP socksgate_connections_active Currently open client connections.\n# TYPE socksgate_connections_active gauge\n")
	fmt.Fprintf(&b, "socksgate_connections_active %d\n", st.Socks.Active)
	b.WriteString("# HELP socksgate_upstream_failures_total Failed upstream dials.\n# TYPE socksgate_upstream_failures_total counter\n")
	fmt.Fprintf(&b, "socksgate_upstream_failures_total %d\n", st.Socks.UpstreamFailures)
	b.WriteString("# HELP socksgate_bytes_total Relayed bytes by direction.\n# TYPE socksgate_bytes_total counter\n")
	fmt.Fprintf(&b, "socksgate_bytes_total{direction=\"client_to_upstream\"} %d\n", st.Socks.ClientToUpstreamByte)
	fmt.Fprintf(&b, "socksgate_bytes_total{direction=\"upstream_to_client\"} %d\n", st.Socks.UpstreamToClientByte)

	if e := st.EBPF; e != nil {
		b.WriteString("# HELP socksgate_ebpf_packets_total Packets processed by the eBPF programs.\n# TYPE socksgate_ebpf_packets_total counter\n")
		fmt.Fprintf(&b, "socksgate_ebpf_packets_total{stage=\"ingress\"} %d\n", e.IngressPackets)
		fmt.Fprintf(&b, "socksgate_ebpf_packets_total{stage=\"redirected\"} %d\n", e.RedirectedPackets)
		fmt.Fprintf(&b, "socksgate_ebpf_packets_total{stage=\"egress\"} %d\n", e.EgressPackets)
		fmt.Fprintf(&b, "socksgate_ebpf_packets_total{stage=\"udp_dropped\"} %d\n", e.UDPDropped)
		fmt.Fprintf(&b, "socksgate_ebpf_packets_total{stage=\"icmp_tunneled\"} %d\n", e.ICMPTunneled)
		fmt.Fprintf(&b, "socksgate_ebpf_packets_total{stage=\"icmp_dropped\"} %d\n", e.ICMPDropped)
		b.WriteString("# HELP socksgate_ebpf_bypass_bytes_total Bytes that did not enter the upstream pool.\n# TYPE socksgate_ebpf_bypass_bytes_total counter\n")
		fmt.Fprintf(&b, "socksgate_ebpf_bypass_bytes_total{reason=\"udp\"} %d\n", e.UDPPassedBytes)
		fmt.Fprintf(&b, "socksgate_ebpf_bypass_bytes_total{reason=\"udp_blocked\"} %d\n", e.UDPDroppedBytes)
		fmt.Fprintf(&b, "socksgate_ebpf_bypass_bytes_total{reason=\"ipv6\"} %d\n", e.IPv6Bytes)
		fmt.Fprintf(&b, "socksgate_ebpf_bypass_bytes_total{reason=\"other\"} %d\n", e.OtherBytes)
		fmt.Fprintf(&b, "socksgate_ebpf_bypass_bytes_total{reason=\"icmp\"} %d\n", e.ICMPBytes)
		b.WriteString("# HELP socksgate_ebpf_new_flows_total Flows installed in the redirect table.\n# TYPE socksgate_ebpf_new_flows_total counter\n")
		fmt.Fprintf(&b, "socksgate_ebpf_new_flows_total %d\n", e.NewFlows)
	}

	fmt.Fprint(w, b.String())
}

func escape(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return strings.ReplaceAll(s, `"`, `\"`)
}
