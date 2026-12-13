package admin

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"socksgate/internal/redirect"
	"socksgate/internal/socks"
	"socksgate/internal/upstream"
)

type fakeRuntime struct {
	status      Status
	flows       []redirect.Flow
	ready       bool
	doc         ConfigDocument
	update      UpdateResult
	updateErr   error
	validateErr error
	gotYAML     []byte
	gotPersist  bool
	gotRevision string
	testedName  string
	testErr     error
}

func (f *fakeRuntime) Status() Status                 { return f.status }
func (f *fakeRuntime) Upstreams() []upstream.Snapshot { return f.status.Upstreams }
func (f *fakeRuntime) Flows(int, redirect.FlowFilter) ([]redirect.Flow, bool, error) {
	return f.flows, false, nil
}
func (f *fakeRuntime) Ready() bool { return f.ready }
func (f *fakeRuntime) ConfigDocument() (ConfigDocument, error) {
	return f.doc, nil
}
func (f *fakeRuntime) ValidateConfig(yaml []byte) error {
	if f.validateErr != nil {
		return f.validateErr
	}
	return nil
}
func (f *fakeRuntime) PacketEvents(int) []redirect.PacketEvent {
	return []redirect.PacketEvent{{
		SourceIP:        []byte{192, 0, 2, 9},
		SourcePort:      5555,
		DestinationIP:   []byte{8, 8, 8, 8},
		DestinationPort: 53,
		Action:          "passed",
		Domain:          "example.com",
	}}
}
func (f *fakeRuntime) TestUpstream(name string) error {
	f.testedName = name
	return f.testErr
}
func (f *fakeRuntime) UpdateConfig(yaml []byte, persist bool, revision string) (UpdateResult, error) {
	f.gotYAML = yaml
	f.gotRevision = revision
	f.gotPersist = persist
	return f.update, f.updateErr
}

func newFake() *fakeRuntime {
	return &fakeRuntime{
		ready: true,
		status: Status{
			Version:       "test",
			UptimeSeconds: 12.5,
			Interface:     "eth0",
			InterceptAddr: "192.0.2.1:1234",
			Upstreams: []upstream.Snapshot{
				{Name: "u1", Kind: "socks5", Server: "proxy:1080", Healthy: true, LatencyMS: 12.5, BytesUp: 1234, BytesDown: 5678},
			},
			Socks: socks.Snapshot{Accepted: 3, Active: 1},
			EBPF:  &EBPFStats{IngressPackets: 10, RedirectedPackets: 5, EgressPackets: 4, NewFlows: 1},
		},
		flows: []redirect.Flow{{
			ClientIP:        []byte{192, 0, 2, 9},
			ClientPort:      5555,
			DestinationIP:   []byte{93, 184, 216, 34},
			DestinationPort: 443,
			AgeSeconds:      3,
		}},
		doc:    ConfigDocument{Path: "/etc/socksgate.yaml", YAML: "upstreams: []\n"},
		update: UpdateResult{Saved: true, Applied: []string{"upstreams"}},
	}
}

func do(t *testing.T, h http.Handler, method, path, body, token string) *httptest.ResponseRecorder {
	t.Helper()
	var r *http.Request
	if body != "" {
		r = httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestAuth(t *testing.T) {
	rt := newFake()
	h := New(Deps{Runtime: rt, Token: "secret", GUI: true}).Handler()

	if w := do(t, h, "GET", "/api/v1/status", "", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("without token: code = %d, want 401", w.Code)
	}
	if w := do(t, h, "GET", "/api/v1/status", "", "wrong"); w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token: code = %d, want 401", w.Code)
	}
	if w := do(t, h, "GET", "/api/v1/status", "", "secret"); w.Code != http.StatusOK {
		t.Fatalf("with token: code = %d, want 200", w.Code)
	}
	if w := do(t, h, "GET", "/healthz", "", ""); w.Code != http.StatusOK {
		t.Fatalf("healthz: code = %d", w.Code)
	}
}

func TestNoTokenMeansOpen(t *testing.T) {
	h := New(Deps{Runtime: newFake()}).Handler()
	if w := do(t, h, "GET", "/api/v1/status", "", ""); w.Code != http.StatusOK {
		t.Fatalf("code = %d, want 200", w.Code)
	}
}

func TestReadonlyToken(t *testing.T) {
	rt := newFake()
	h := New(Deps{Runtime: rt, Token: "admin", ReadonlyToken: "monitor"}).Handler()

	// The read-only token reaches every monitoring endpoint.
	for _, path := range []string{"/api/v1/status", "/api/v1/upstreams", "/api/v1/flows", "/api/v1/monitor", "/metrics"} {
		if w := do(t, h, "GET", path, "", "monitor"); w.Code != http.StatusOK {
			t.Errorf("readonly GET %s: code = %d, want 200", path, w.Code)
		}
	}
	// It cannot read or write the configuration.
	for _, tc := range []struct{ method, path, body string }{
		{"GET", "/api/v1/config", ""},
		{"PUT", "/api/v1/config", `{"yaml":"x"}`},
		{"POST", "/api/v1/config/validate", `{"yaml":"x"}`},
	} {
		if w := do(t, h, tc.method, tc.path, tc.body, "monitor"); w.Code != http.StatusUnauthorized {
			t.Errorf("readonly %s %s: code = %d, want 401", tc.method, tc.path, w.Code)
		}
	}
	// The main token still works everywhere.
	if w := do(t, h, "GET", "/api/v1/config", "", "admin"); w.Code != http.StatusOK {
		t.Errorf("admin GET config: code = %d, want 200", w.Code)
	}
	if w := do(t, h, "PUT", "/api/v1/config", `{"yaml":"x"}`, "admin"); w.Code != http.StatusOK {
		t.Errorf("admin PUT config: code = %d, want 200", w.Code)
	}

	// Without a configured read-only token it is rejected.
	h = New(Deps{Runtime: rt, Token: "admin"}).Handler()
	if w := do(t, h, "GET", "/api/v1/status", "", "monitor"); w.Code != http.StatusUnauthorized {
		t.Errorf("unconfigured readonly token: code = %d, want 401", w.Code)
	}
}

func TestMonitor(t *testing.T) {
	h := New(Deps{Runtime: newFake()}).Handler()
	w := do(t, h, "GET", "/api/v1/monitor", "", "")
	if w.Code != http.StatusOK {
		t.Fatalf("code = %d, want 200", w.Code)
	}
	var m MonitorStatus
	if err := json.Unmarshal(w.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	if !m.Ready || m.Upstreams.Total != 1 || m.Upstreams.Healthy != 1 || m.Upstreams.Down != 0 {
		t.Fatalf("unexpected monitor status: %+v", m)
	}
	if m.Version != "test" || m.Socks.Accepted != 3 {
		t.Fatalf("unexpected monitor status: %+v", m)
	}
}

func TestReadyz(t *testing.T) {
	rt := newFake()
	h := New(Deps{Runtime: rt}).Handler()
	if w := do(t, h, "GET", "/readyz", "", ""); w.Code != http.StatusOK {
		t.Fatalf("ready: code = %d", w.Code)
	}
	rt.ready = false
	if w := do(t, h, "GET", "/readyz", "", ""); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("not ready: code = %d, want 503", w.Code)
	}
}

func TestStatusAndFlows(t *testing.T) {
	h := New(Deps{Runtime: newFake()}).Handler()

	w := do(t, h, "GET", "/api/v1/status", "", "")
	if w.Code != http.StatusOK {
		t.Fatalf("status code = %d", w.Code)
	}
	var st Status
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.Version != "test" || len(st.Upstreams) != 1 || st.EBPF == nil {
		t.Fatalf("unexpected status: %+v", st)
	}

	w = do(t, h, "GET", "/api/v1/flows?limit=5", "", "")
	if w.Code != http.StatusOK {
		t.Fatalf("flows code = %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "93.184.216.34") {
		t.Fatalf("flows body = %s", w.Body.String())
	}
}

func TestConfigEndpoints(t *testing.T) {
	rt := newFake()
	h := New(Deps{Runtime: rt}).Handler()

	w := do(t, h, "GET", "/api/v1/config", "", "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "/etc/socksgate.yaml") {
		t.Fatalf("get config: %d %s", w.Code, w.Body.String())
	}

	body := `{"yaml":"upstreams:\n  - name: a\n    url: socks5://h:1\n","persist":true}`
	w = do(t, h, "PUT", "/api/v1/config", body, "")
	if w.Code != http.StatusOK {
		t.Fatalf("put config: %d %s", w.Code, w.Body.String())
	}
	if !strings.Contains(string(rt.gotYAML), "name: a") || !rt.gotPersist {
		t.Fatalf("update not forwarded: yaml=%q persist=%v", rt.gotYAML, rt.gotPersist)
	}

	w = do(t, h, "POST", "/api/v1/config/validate", `{"yaml":"ok: true"}`, "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"valid": true`) {
		t.Fatalf("validate ok: %d %s", w.Code, w.Body.String())
	}

	rt.validateErr = fmt.Errorf("bad configuration")
	w = do(t, h, "POST", "/api/v1/config/validate", `{"yaml":"bad"}`, "")
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "bad configuration") {
		t.Fatalf("validate bad: %d %s", w.Code, w.Body.String())
	}
}

func TestMetrics(t *testing.T) {
	h := New(Deps{Runtime: newFake()}).Handler()
	w := do(t, h, "GET", "/metrics", "", "")
	if w.Code != http.StatusOK {
		t.Fatalf("code = %d", w.Code)
	}
	for _, want := range []string{
		"socksgate_upstream_healthy",
		"socksgate_connections_total 3",
		"socksgate_ebpf_packets_total",
		"socksgate_process_threads",
		"socksgate_load_average",
		"socksgate_upstream_bytes_total{name=\"u1\",direction=\"up\"} 1234",
	} {
		if !strings.Contains(w.Body.String(), want) {
			t.Errorf("metrics missing %q", want)
		}
	}
}

func TestGUIAndDocs(t *testing.T) {
	h := New(Deps{Runtime: newFake(), GUI: true}).Handler()
	if w := do(t, h, "GET", "/", "", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "<title>socksgate</title>") {
		t.Fatalf("gui: %d", w.Code)
	}
	if w := do(t, h, "GET", "/api/docs", "", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "SwaggerUIBundle") {
		t.Fatalf("docs: %d", w.Code)
	}
	if w := do(t, h, "GET", "/api/openapi.yaml", "", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "openapi: 3.0.3") {
		t.Fatalf("openapi: %d", w.Code)
	}
	if w := do(t, h, "GET", "/docs", "", ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "socksgate documentation") {
		t.Fatalf("documentation: %d", w.Code)
	}
	if w := do(t, h, "GET", "/", "", ""); !strings.Contains(w.Body.String(), `href="/docs"`) {
		t.Fatal("GUI has no documentation link")
	}

	h = New(Deps{Runtime: newFake(), GUI: false}).Handler()
	if w := do(t, h, "GET", "/", "", ""); strings.Contains(w.Body.String(), "<title>socksgate</title>") {
		t.Fatal("GUI should be disabled")
	}
}

func TestWriteRequiresJSONContentType(t *testing.T) {
	h := New(Deps{Runtime: newFake()}).Handler()
	req := httptest.NewRequest("PUT", "/api/v1/config", strings.NewReader(`{"yaml":"x"}`))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("code = %d, want 400 without a JSON content type", w.Code)
	}
}

func TestSecurityHeaders(t *testing.T) {
	h := New(Deps{Runtime: newFake()}).Handler()
	w := do(t, h, "GET", "/healthz", "", "")
	for _, name := range []string{
		"X-Content-Type-Options",
		"X-Frame-Options",
		"Referrer-Policy",
		"Cross-Origin-Opener-Policy",
		"Cross-Origin-Resource-Policy",
		"Permissions-Policy",
	} {
		if w.Header().Get(name) == "" {
			t.Errorf("missing %s header", name)
		}
	}
}

func TestSwaggerAssetsAreLocal(t *testing.T) {
	h := New(Deps{Runtime: newFake()}).Handler()
	for _, path := range []string{"/api/swagger/swagger-ui.css", "/api/swagger/swagger-ui-bundle.js"} {
		if w := do(t, h, "GET", path, "", ""); w.Code != http.StatusOK || w.Body.Len() == 0 {
			t.Fatalf("%s: %d (%d bytes)", path, w.Code, w.Body.Len())
		}
	}
	if w := do(t, h, "GET", "/api/docs", "", ""); strings.Contains(w.Body.String(), "unpkg.com") {
		t.Fatal("docs page still references unpkg.com")
	}
}

func TestContentSecurityPolicy(t *testing.T) {
	h := New(Deps{Runtime: newFake(), GUI: true}).Handler()

	gui := do(t, h, "GET", "/", "", "").Header().Get("Content-Security-Policy")
	if !strings.Contains(gui, "script-src") || !strings.Contains(gui, "connect-src 'self'") {
		t.Errorf("GUI CSP = %q", gui)
	}
	api := do(t, h, "GET", "/api/v1/status", "", "").Header().Get("Content-Security-Policy")
	if !strings.Contains(api, "default-src 'none'") {
		t.Errorf("API CSP = %q", api)
	}
	docs := do(t, h, "GET", "/api/docs", "", "").Header().Get("Content-Security-Policy")
	if !strings.Contains(docs, "script-src 'self'") {
		t.Errorf("docs CSP = %q", docs)
	}
}

func TestTestUpstream(t *testing.T) {
	rt := newFake()
	h := New(Deps{Runtime: rt}).Handler()

	w := do(t, h, "POST", "/api/v1/upstreams/test", `{"name":"u1"}`, "")
	if w.Code != http.StatusOK || rt.testedName != "u1" {
		t.Fatalf("code = %d, tested = %q", w.Code, rt.testedName)
	}

	rt.testErr = fmt.Errorf("dial failed")
	w = do(t, h, "POST", "/api/v1/upstreams/test", `{"name":"u1"}`, "")
	if w.Code != http.StatusBadGateway || !strings.Contains(w.Body.String(), "dial failed") {
		t.Fatalf("code = %d, body = %s", w.Code, w.Body.String())
	}

	w = do(t, h, "POST", "/api/v1/upstreams/test", `{}`, "")
	if w.Code != http.StatusBadRequest {
		t.Fatalf("code = %d, want 400 for a missing name", w.Code)
	}
}

func TestUDPEvents(t *testing.T) {
	h := New(Deps{Runtime: newFake()}).Handler()
	w := do(t, h, "GET", "/api/v1/udp-events?limit=5", "", "")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "example.com") {
		t.Fatalf("code = %d, body = %s", w.Code, w.Body.String())
	}
}

func TestServeSelfSigned(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	srv := New(Deps{Runtime: newFake(), GUI: true, SelfSigned: true})
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ctx, ln) }()

	client := &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}},
		Timeout:   5 * time.Second,
	}
	resp, err := client.Get("https://" + ln.Addr().String() + "/healthz")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("code = %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Strict-Transport-Security"); got == "" {
		t.Error("missing HSTS header")
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Serve: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("server did not stop")
	}
}

func TestLiveSettings(t *testing.T) {
	settings := NewSettings("first", "monitor", true)
	h := New(Deps{Runtime: newFake(), Settings: settings}).Handler()

	if w := do(t, h, "GET", "/api/v1/status", "", "first"); w.Code != http.StatusOK {
		t.Fatalf("first token: %d", w.Code)
	}
	if w := do(t, h, "GET", "/api/v1/status", "", "monitor"); w.Code != http.StatusOK {
		t.Fatalf("readonly token: %d", w.Code)
	}
	if w := do(t, h, "GET", "/api/v1/config", "", "monitor"); w.Code != http.StatusUnauthorized {
		t.Fatalf("readonly token on config: %d", w.Code)
	}

	settings.Set("second", "", false)
	if w := do(t, h, "GET", "/api/v1/status", "", "first"); w.Code != http.StatusUnauthorized {
		t.Fatalf("old token still accepted: %d", w.Code)
	}
	if w := do(t, h, "GET", "/api/v1/status", "", "second"); w.Code != http.StatusOK {
		t.Fatalf("new token: %d", w.Code)
	}
	if w := do(t, h, "GET", "/", "", "second"); strings.Contains(w.Body.String(), "<title>socksgate</title>") {
		t.Fatal("GUI still served after it was disabled")
	}
}

func TestConfigConflict(t *testing.T) {
	rt := newFake()
	rt.updateErr = ErrConfigConflict
	h := New(Deps{Runtime: rt}).Handler()

	w := do(t, h, "PUT", "/api/v1/config", `{"yaml":"x","revision":"old"}`, "")
	if w.Code != http.StatusConflict {
		t.Fatalf("code = %d, want 409", w.Code)
	}
	if rt.gotRevision != "old" {
		t.Fatalf("revision = %q", rt.gotRevision)
	}
}
