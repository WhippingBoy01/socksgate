package gateway

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"socksgate/internal/admin"
	"socksgate/internal/config"
	"socksgate/internal/socks"
)

func mustConfig(t *testing.T, doc string) *config.Config {
	t.Helper()
	cfg, err := config.Load([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

const secretKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

const secretConfig = `
admin:
  listen: 127.0.0.1:9090
  token: supertoken
wireguard:
  - interface: wg0
    private_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    address: ["10.0.0.1/32"]
    peers:
      - public_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
        preshared_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
        endpoint: 127.0.0.1:51820
        allowed_ips: ["0.0.0.0/0"]
upstreams:
  - name: a
    url: socks5://user:pass@proxy.example.com:1080
  - name: b
    url: socks5://plain@proxy2.example.com:1080
`

func TestRedactAndMergeSecrets(t *testing.T) {
	orig := mustConfig(t, secretConfig)

	redacted := redactConfig(orig)
	if strings.Contains(redacted.Upstreams[0].URL, "pass") {
		t.Fatalf("password not redacted: %s", redacted.Upstreams[0].URL)
	}
	if redacted.Admin.Token != SecretPlaceholder {
		t.Fatalf("token not redacted: %q", redacted.Admin.Token)
	}
	if redacted.Upstreams[1].URL != orig.Upstreams[1].URL {
		t.Fatalf("URL without password changed: %s", redacted.Upstreams[1].URL)
	}
	if redacted.WireGuard[0].PrivateKey != SecretPlaceholder ||
		redacted.WireGuard[0].Peers[0].PresharedKey != SecretPlaceholder {
		t.Fatalf("wireguard keys not redacted: %+v", redacted.WireGuard[0])
	}

	data, err := yaml.Marshal(redacted)
	if err != nil {
		t.Fatal(err)
	}
	submitted := mustConfig(t, string(data))
	merged, err := mergeSecrets(submitted, orig)
	if err != nil {
		t.Fatal(err)
	}
	if merged.Upstreams[0].URL != orig.Upstreams[0].URL {
		t.Fatalf("merged URL = %s, want %s", merged.Upstreams[0].URL, orig.Upstreams[0].URL)
	}
	if merged.Admin.Token != "supertoken" {
		t.Fatalf("merged token = %q", merged.Admin.Token)
	}
	if merged.WireGuard[0].PrivateKey != secretKey || merged.WireGuard[0].Peers[0].PresharedKey != secretKey {
		t.Fatalf("wireguard secrets not restored: %+v", merged.WireGuard[0])
	}
}

func TestMergeSecretsUnknownUpstream(t *testing.T) {
	orig := mustConfig(t, secretConfig)
	submitted := mustConfig(t, `
upstreams:
  - name: new
    url: socks5://user:__SOCKSGATE_SECRET__@proxy.example.com:1080
`)
	if _, err := mergeSecrets(submitted, orig); err == nil {
		t.Fatal("expected an error for a placeholder without a matching upstream")
	}
}

func TestRestartRequiredFields(t *testing.T) {
	base := mustConfig(t, `
upstreams:
  - name: a
    url: socks5://h:1
`)
	changed := mustConfig(t, `
log_level: debug
admin: {listen: "127.0.0.1:9999"}
sniff: {enabled: true, timeout: 50ms}
relay: {idle_timeout: 5s}
wireguard:
  - interface: wg0
    private_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    address: ["10.0.0.1/32"]
    peers:
      - public_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
        endpoint: 127.0.0.1:51820
        allowed_ips: ["0.0.0.0/0"]
upstreams:
  - name: a
    url: socks5://h:1
`)
	got := strings.Join(restartRequiredFields(base, changed), ",")
	want := "admin.listen"
	if got != want {
		t.Fatalf("restart fields = %q, want %q", got, want)
	}
	if fields := restartRequiredFields(base, base); len(fields) != 0 {
		t.Fatalf("unchanged config reported %v", fields)
	}

	// A YAML round trip must not look like a change (pointer identity).
	data, err := yaml.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	roundTripped := mustConfig(t, string(data))
	if fields := restartRequiredFields(base, roundTripped); len(fields) != 0 {
		t.Fatalf("round-tripped config reported %v", fields)
	}
	if fields := changedUpstreamSections(base, roundTripped); len(fields) != 0 {
		t.Fatalf("round-tripped config reported %v", fields)
	}
}

func TestChangedUpstreamSections(t *testing.T) {
	base := mustConfig(t, `
upstreams:
  - name: a
    url: socks5://h:1
`)
	changed := mustConfig(t, `
balancing: {strategy: round_robin}
health: {interval: 3s}
relay: {dial_timeout: 4s}
upstreams:
  - name: b
    url: socks5://h:2
`)
	got := strings.Join(changedUpstreamSections(base, changed), ",")
	want := "upstreams,selection,health,relay.dial_timeout"
	if got != want {
		t.Fatalf("changed sections = %q, want %q", got, want)
	}
	if fields := changedUpstreamSections(base, base); len(fields) != 0 {
		t.Fatalf("unchanged config reported %v", fields)
	}
}

func TestSaveConfig(t *testing.T) {
	cfg := mustConfig(t, secretConfig)
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte("previous: content\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if err := saveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Fatalf("config mode = %o, want 600", perm)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	reloaded, err := config.Load(data)
	if err != nil {
		t.Fatalf("saved config does not reload: %v", err)
	}
	if reloaded.Upstreams[0].URL != cfg.Upstreams[0].URL {
		t.Fatalf("round trip changed URL: %s", reloaded.Upstreams[0].URL)
	}

	// The first save keeps the previous file content as .orig.
	backup, err := os.ReadFile(path + ".orig")
	if err != nil {
		t.Fatalf("no backup written: %v", err)
	}
	if string(backup) != "previous: content\n" {
		t.Fatalf("backup = %q", backup)
	}
	if st, err := os.Stat(path + ".orig"); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode = %v", st.Mode().Perm())
	}

	// A second save does not overwrite the original backup.
	cfg.Upstreams[0].URL = "socks5://other:1"
	if err := saveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	if again, _ := os.ReadFile(path + ".orig"); string(again) != string(backup) {
		t.Fatal("the backup was overwritten")
	}
}

func TestRuntimeUpdateConfig(t *testing.T) {
	ctx := context.Background()
	cfg := mustConfig(t, `
upstreams:
  - {name: a, url: "socks5://127.0.0.1:1080", health: {enabled: false}}
`)
	levelVar := new(slog.LevelVar)
	rt, err := New(ctx, Options{
		ConfigPath:    filepath.Join(t.TempDir(), "config.yaml"),
		Config:        cfg,
		Logger:        slog.Default(),
		Metrics:       socks.NewMetrics(),
		InterceptAddr: "127.0.0.1:15001",
		LocalIPs:      []net.IP{net.ParseIP("127.0.0.1")},
		Version:       "test",
		Started:       time.Now(),
		LogLevel:      levelVar,
	})
	if err != nil {
		t.Fatal(err)
	}

	oldPool := rt.Pool()
	res, err := rt.UpdateConfig([]byte(`
log_level: debug
upstreams:
  - {name: b, url: "socks5://127.0.0.1:1081", health: {enabled: false}}
`), false, "")
	if err != nil {
		t.Fatal(err)
	}
	if rt.Pool() == oldPool {
		t.Fatal("pool was not hot-swapped")
	}
	if rt.Switcher().Pool() != rt.Pool() {
		t.Fatal("switcher does not point at the new pool")
	}
	if len(res.Applied) != 2 || res.Applied[0] != "log_level" || res.Applied[1] != "upstreams" {
		t.Fatalf("applied = %v", res.Applied)
	}
	if len(res.RestartRequired) != 0 {
		t.Fatalf("restart_required = %v", res.RestartRequired)
	}
	if levelVar.Level() != slog.LevelDebug {
		t.Fatalf("log level = %v, want debug", levelVar.Level())
	}

	before := rt.Pool()
	if _, err := rt.UpdateConfig([]byte("upstreams: []"), false, ""); err == nil {
		t.Fatal("expected invalid config to be rejected")
	}
	if rt.Pool() != before {
		t.Fatal("pool changed after a failed update")
	}
}

func TestBuildPoolPeerEndpoint(t *testing.T) {
	cfg := mustConfig(t, `
wireguard:
  - name: wg-test
    private_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    address: ["10.0.0.1/32"]
    peers:
      - public_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
        endpoint: "198.51.100.7:51820"
        allowed_ips: ["0.0.0.0/0"]
upstreams:
  - {name: wg, type: wireguard, interface: wg-test}
`)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	pool, err := buildPool(context.Background(), cfg,
		[]listenerSpec{{ip: net.ParseIP("127.0.0.1"), port: 15001}},
		[]net.IP{net.ParseIP("127.0.0.1")}, logger)
	if err != nil {
		t.Fatal(err)
	}
	snaps := pool.Snapshots()
	if len(snaps) != 1 {
		t.Fatalf("upstreams = %d", len(snaps))
	}
	if snaps[0].PeerEndpoint != "198.51.100.7:51820" {
		t.Fatalf("peer endpoint = %q", snaps[0].PeerEndpoint)
	}
}

func TestPinAddresses(t *testing.T) {
	ips := []net.IP{
		net.ParseIP("2001:db8::1"),
		net.ParseIP("192.0.2.1"),
		net.ParseIP("192.0.2.1"),
		net.ParseIP("2001:db8::2"),
	}
	got := pinAddresses(ips, "1080")
	want := []string{"192.0.2.1:1080", "[2001:db8::1]:1080", "[2001:db8::2]:1080"}
	if !slices.Equal(got, want) {
		t.Fatalf("pinned = %v, want %v", got, want)
	}
}

func TestRuntimeLiveConfig(t *testing.T) {
	ctx := context.Background()
	cfg := mustConfig(t, `
upstreams:
  - {name: a, url: "socks5://127.0.0.1:1080", health: {enabled: false}}
`)
	live := socks.NewLiveConfig(nil, 0)
	rt, err := New(ctx, Options{
		ConfigPath:    filepath.Join(t.TempDir(), "config.yaml"),
		Config:        cfg,
		Logger:        slog.Default(),
		Metrics:       socks.NewMetrics(),
		InterceptAddr: "127.0.0.1:15001",
		LocalIPs:      []net.IP{net.ParseIP("127.0.0.1")},
		Version:       "test",
		Started:       time.Now(),
		Live:          live,
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := rt.UpdateConfig([]byte(`
sniff: {enabled: true, timeout: 50ms, max_bytes: 2048}
relay: {idle_timeout: 7s}
upstreams:
  - {name: a, url: "socks5://127.0.0.1:1080", health: {enabled: false}}
`), false, "")
	if err != nil {
		t.Fatal(err)
	}
	if live.Sniff() == nil || live.Sniff().MaxBytes != 2048 {
		t.Fatalf("sniff not applied: %+v", live.Sniff())
	}
	if live.IdleTimeout() != 7*time.Second {
		t.Fatalf("idle timeout = %v", live.IdleTimeout())
	}
	if len(res.RestartRequired) != 0 {
		t.Fatalf("restart_required = %v", res.RestartRequired)
	}
	found := map[string]bool{}
	for _, f := range res.Applied {
		found[f] = true
	}
	if !found["sniff"] || !found["relay.idle_timeout"] {
		t.Fatalf("applied = %v", res.Applied)
	}
}

func TestRuntimeHotAdminSettings(t *testing.T) {
	ctx := context.Background()
	cfg := mustConfig(t, `
upstreams:
  - {name: a, url: "socks5://127.0.0.1:1080", health: {enabled: false}}
`)
	settings := admin.NewSettings("old", "", true)
	rt, err := New(ctx, Options{
		ConfigPath:    filepath.Join(t.TempDir(), "config.yaml"),
		Config:        cfg,
		Logger:        slog.Default(),
		Metrics:       socks.NewMetrics(),
		InterceptAddr: "127.0.0.1:15001",
		LocalIPs:      []net.IP{net.ParseIP("127.0.0.1")},
		Version:       "test",
		Started:       time.Now(),
		AdminSettings: settings,
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := rt.UpdateConfig([]byte(`
admin: {token: new, gui: false}
upstreams:
  - {name: a, url: "socks5://127.0.0.1:1080", health: {enabled: false}}
`), false, "")
	if err != nil {
		t.Fatal(err)
	}
	token, _, gui := settings.Get()
	if token != "new" || gui {
		t.Fatalf("settings = %q gui=%v", token, gui)
	}
	if len(res.RestartRequired) != 0 {
		t.Fatalf("restart_required = %v", res.RestartRequired)
	}
	found := false
	for _, f := range res.Applied {
		if f == "admin.auth" {
			found = true
		}
	}
	if !found {
		t.Fatalf("applied = %v", res.Applied)
	}
}

type fakeWireGuard struct {
	calls int
	err   error
}

func (f *fakeWireGuard) Reconcile(*config.Config) error {
	f.calls++
	return f.err
}

func TestRuntimeHotWireGuard(t *testing.T) {
	ctx := context.Background()
	cfg := mustConfig(t, `
upstreams:
  - {name: a, url: "socks5://127.0.0.1:1080", health: {enabled: false}}
`)
	wg := &fakeWireGuard{}
	rt, err := New(ctx, Options{
		ConfigPath:    filepath.Join(t.TempDir(), "config.yaml"),
		Config:        cfg,
		Logger:        slog.Default(),
		Metrics:       socks.NewMetrics(),
		InterceptAddr: "127.0.0.1:15001",
		LocalIPs:      []net.IP{net.ParseIP("127.0.0.1")},
		Version:       "test",
		Started:       time.Now(),
		WireGuard:     wg,
	})
	if err != nil {
		t.Fatal(err)
	}

	res, err := rt.UpdateConfig([]byte(`
wireguard:
  - name: wg0
    private_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    address: ["10.0.0.1/32"]
    peers:
      - public_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
        endpoint: 127.0.0.1:51820
        allowed_ips: ["0.0.0.0/0"]
upstreams:
  - {name: a, url: "socks5://127.0.0.1:1080", health: {enabled: false}}
`), false, "")
	if err != nil {
		t.Fatal(err)
	}
	if wg.calls != 1 {
		t.Fatalf("reconcile calls = %d", wg.calls)
	}
	if len(res.RestartRequired) != 0 {
		t.Fatalf("restart_required = %v", res.RestartRequired)
	}
	found := false
	for _, f := range res.Applied {
		if f == "wireguard" {
			found = true
		}
	}
	if !found {
		t.Fatalf("applied = %v", res.Applied)
	}

	// A failing reconcile must abort the update.
	wg.err = fmt.Errorf("boom")
	if _, err := rt.UpdateConfig([]byte(`
wireguard:
  - name: wg1
    private_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
    address: ["10.0.0.2/32"]
    peers:
      - public_key: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
        endpoint: 127.0.0.1:51821
        allowed_ips: ["0.0.0.0/0"]
upstreams:
  - {name: a, url: "socks5://127.0.0.1:1080", health: {enabled: false}}
`), false, ""); err == nil {
		t.Fatal("expected the reconcile error to abort the update")
	}
}

func TestBuildPoolRoutes(t *testing.T) {
	cfg := mustConfig(t, `
upstreams:
  - {name: a, url: "socks5://127.0.0.1:1080"}
  - {name: b, group: wg}
routing:
  - {domains: [dr.dk], group: wg}
  - {dscp: [46], group: wg}
  - {src: ["192.0.2.0/24"], dst: ["93.184.216.0/24"], ports: [8443], group: wg, override: true}
routing_fallback_group: wg
`)
	pool, err := buildPool(context.Background(), cfg,
		[]listenerSpec{{ip: net.ParseIP("127.0.0.1"), port: 15001}},
		[]net.IP{net.ParseIP("127.0.0.1")}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	groups := pool.RouteGroups()
	if len(groups) != 3 || groups[0] != "wg" || groups[1] != "wg" || groups[2] != "wg" {
		t.Fatalf("route groups = %v, want [wg wg wg]", groups)
	}
	if got := pool.FallbackGroup(); got != "wg" {
		t.Fatalf("fallback group = %q, want wg", got)
	}
	if g, _ := pool.RouteFor("example.com", nil, net.ParseIP("93.184.216.34"), 443, 46); g != "wg" {
		t.Fatalf("DSCP route = %q, want wg", g)
	}
	if g, _ := pool.RouteFor("example.com", nil, net.ParseIP("93.184.216.34"), 443, 0); g != "" {
		t.Fatalf("DSCP route matched DSCP 0: %q", g)
	}

	src := net.ParseIP("192.0.2.5")
	dst := net.ParseIP("93.184.216.10")
	if g, override := pool.RouteFor("example.com", src, dst, 8443, 0); g != "wg" || !override {
		t.Fatalf("src/dst/port route = %q override=%v", g, override)
	}
	if g, _ := pool.RouteFor("example.com", net.ParseIP("198.51.100.1"), dst, 8443, 0); g != "" {
		t.Fatalf("src route matched a foreign source: %q", g)
	}
	if g, _ := pool.RouteFor("example.com", src, dst, 443, 0); g != "" {
		t.Fatalf("port route matched the wrong port: %q", g)
	}
}

func TestRuntimeConfigRevision(t *testing.T) {
	ctx := context.Background()
	cfg := mustConfig(t, `
upstreams:
  - {name: a, url: "socks5://127.0.0.1:1080", health: {enabled: false}}
`)
	rt, err := New(ctx, Options{
		ConfigPath:    filepath.Join(t.TempDir(), "config.yaml"),
		Config:        cfg,
		Logger:        slog.Default(),
		Metrics:       socks.NewMetrics(),
		InterceptAddr: "127.0.0.1:15001",
		LocalIPs:      []net.IP{net.ParseIP("127.0.0.1")},
		Version:       "test",
		Started:       time.Now(),
	})
	if err != nil {
		t.Fatal(err)
	}

	doc, err := rt.ConfigDocument()
	if err != nil {
		t.Fatal(err)
	}
	if doc.Revision == "" {
		t.Fatal("no revision in the document")
	}

	// A stale revision is rejected and nothing changes.
	oldRevision := doc.Revision
	updated := strings.Replace(doc.YAML, "127.0.0.1:1080", "127.0.0.1:1081", 1)
	if _, err := rt.UpdateConfig([]byte(updated), false, "stale"); !errors.Is(err, admin.ErrConfigConflict) {
		t.Fatalf("err = %v, want a conflict", err)
	}
	if cur, _ := rt.ConfigDocument(); cur.Revision != oldRevision {
		t.Fatal("configuration changed after a rejected update")
	}

	// The current revision is accepted and returns the new one.
	res, err := rt.UpdateConfig([]byte(updated), false, oldRevision)
	if err != nil {
		t.Fatal(err)
	}
	if res.Revision == "" || res.Revision == oldRevision {
		t.Fatalf("revision after update = %q", res.Revision)
	}

	// An empty revision skips the check (CLI/curl compatibility).
	if _, err := rt.UpdateConfig([]byte(doc.YAML), false, ""); err != nil {
		t.Fatal(err)
	}
}

func TestRuntimeRefusesTokenRemovalOnExposedAdmin(t *testing.T) {
	ctx := context.Background()
	cfg := mustConfig(t, `
admin: {listen: "0.0.0.0:9090", token: secret}
upstreams:
  - {name: a, url: "socks5://127.0.0.1:1080", health: {enabled: false}}
`)
	rt, err := New(ctx, Options{
		ConfigPath:    filepath.Join(t.TempDir(), "config.yaml"),
		Config:        cfg,
		Logger:        slog.Default(),
		Metrics:       socks.NewMetrics(),
		InterceptAddr: "127.0.0.1:15001",
		LocalIPs:      []net.IP{net.ParseIP("127.0.0.1")},
		Version:       "test",
		Started:       time.Now(),
		AdminListen:   "0.0.0.0:9090",
	})
	if err != nil {
		t.Fatal(err)
	}

	noToken := string(mustMarshal(t, cfg))
	if _, err := rt.UpdateConfig([]byte(strings.Replace(noToken, "token: secret", "token: \"\"", 1)), false, ""); err == nil {
		t.Fatal("expected removing the token on an exposed listener to fail")
	}
}

func mustMarshal(t *testing.T, cfg *config.Config) []byte {
	t.Helper()
	data, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
