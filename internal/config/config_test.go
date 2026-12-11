package config

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

const minimal = `
upstreams:
  - name: a
    url: socks5://h:1080
`

func TestDefaults(t *testing.T) {
	cfg, err := Load([]byte(minimal))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Balancing.Strategy != "weighted_random" || cfg.Balancing.MaxAttempts != 3 {
		t.Errorf("selection defaults = %+v", cfg.Balancing)
	}
	if cfg.Health.Interval.Std() != 15*time.Second || cfg.Health.Probe != "tcp" {
		t.Errorf("health defaults = %+v", cfg.Health)
	}
	if cfg.Health.Target != "9.9.9.9:443" {
		t.Errorf("health target default = %q", cfg.Health.Target)
	}
	if cfg.Sniff.Enabled || cfg.Sniff.MaxBytes != 4096 {
		t.Errorf("sniff defaults = %+v", cfg.Sniff)
	}
}

func TestFullConfig(t *testing.T) {
	const doc = `
log_level: debug
sniff:
  enabled: false
health:
  interval: 5s
  timeout: 2s
upstreams:
  - name: socks-a
    url: socks5://user:pass@proxy.example.com:1080
    weight: 5
    priority: 0
  - name: wg-a
    type: wireguard
    interface: wg0
    priority: 2
    health:
      probe: connect
      target: 9.9.9.9:443
balancing:
  strategy: least_latency
  max_attempts: 2
`
	cfg, err := Load([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Sniff.Enabled {
		t.Error("sniff should be disabled")
	}
	if cfg.Health.Interval.Std() != 5*time.Second {
		t.Errorf("health interval = %s", cfg.Health.Interval.Std())
	}
	if len(cfg.Upstreams) != 2 {
		t.Fatalf("upstreams = %d", len(cfg.Upstreams))
	}
	h := cfg.HealthFor(cfg.Upstreams[1])
	if h.Probe != "connect" || h.Target != "9.9.9.9:443" {
		t.Errorf("wg health = %+v", h)
	}
	if h.Interval.Std() != 5*time.Second {
		t.Errorf("wg health should inherit the global interval, got %s", h.Interval.Std())
	}
}

func TestUnknownField(t *testing.T) {
	_, err := Load([]byte(minimal + "\nmagic: true\n"))
	if err == nil || !strings.Contains(err.Error(), "magic") {
		t.Fatalf("error = %v, want an unknown-field error", err)
	}
}

func TestSocks5ThroughInterface(t *testing.T) {
	const doc = `
upstreams:
  - {name: via-wg0, url: 'socks5://h:1080', interface: wg0}
  - {name: via-wg1, url: 'socks5://h:1080', interface: wg1}
balancing: {strategy: round_robin}
`
	cfg, err := Load([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Upstreams[0].Interface != "wg0" || cfg.Upstreams[1].Interface != "wg1" {
		t.Errorf("interfaces = %q / %q", cfg.Upstreams[0].Interface, cfg.Upstreams[1].Interface)
	}
}

func TestAdminTokens(t *testing.T) {
	cfg, err := Load([]byte(minimal + "admin: {listen: '127.0.0.1:9090', token: main, readonly_token: ro}"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Admin.Token != "main" || cfg.Admin.ReadonlyToken != "ro" {
		t.Errorf("admin tokens = %q / %q", cfg.Admin.Token, cfg.Admin.ReadonlyToken)
	}
}

func TestInvalidConfigs(t *testing.T) {
	tests := map[string]string{
		"no upstreams":           ``,
		"bad strategy":           minimal + "balancing: {strategy: random}",
		"bad probe":              minimal + "health: {probe: ping}",
		"duplicate upstream":     "upstreams: [{name: a, url: 'socks5://h:1'}, {name: a, url: 'socks5://h:2'}]",
		"socks upstream no url":  "upstreams: [{name: a, type: socks5}]",
		"wireguard socks probe":  "upstreams: [{name: a, type: wireguard, interface: wg0, health: {probe: socks5}}]",
		"negative priority":      "upstreams: [{name: a, url: 'socks5://h:1', priority: -1}]",
		"readonly without token": minimal + "admin: {readonly_token: ro}",
	}
	for name, doc := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := Load([]byte(doc)); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestRoutingConfig(t *testing.T) {
	const doc = `
upstreams:
  - {name: yt, url: 'socks5://h:1', group: youtube}
  - {name: wg, type: wireguard, interface: wg0, group: default}
routing:
  - {domains: [youtube.com, googlevideo.com], group: youtube}
  - {src: [192.168.1.0/24], dst: [0.0.0.0/0], ports: [443], group: default}
  - {dscp: [46], group: youtube}
routing_fallback_group: default
`
	cfg, err := Load([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Routing) != 3 {
		t.Fatalf("routing rules = %d, want 3", len(cfg.Routing))
	}
	if cfg.Routing[2].DSCP[0] != 46 {
		t.Errorf("dscp = %v", cfg.Routing[2].DSCP)
	}
	if cfg.Upstreams[0].Group != "youtube" || cfg.Routing[0].Group != "youtube" {
		t.Errorf("groups not parsed: %+v %+v", cfg.Upstreams[0], cfg.Routing[0])
	}
	if got := cfg.Routing[1].Src[0]; got != "192.168.1.0/24" {
		t.Errorf("src = %q", got)
	}
	if cfg.RoutingFallbackGroup != "default" {
		t.Errorf("fallback group = %q", cfg.RoutingFallbackGroup)
	}
}

func TestRoutingInvalid(t *testing.T) {
	const base = `
upstreams:
  - {name: a, url: 'socks5://h:1', group: g}
`
	tests := map[string]string{
		"unknown group": base + "routing: [{domains: [x.com], group: nope}]",
		"empty match":   base + "routing: [{group: g}]",
		"missing group": base + "routing: [{domains: [x.com]}]",
		"bad cidr":      base + "routing: [{src: [nope], group: g}]",
		"ipv6 cidr":     base + "routing: [{dst: ['2001:db8::/32'], group: g}]",
		"zero port":     base + "routing: [{ports: [0], group: g}]",
		"bad dscp":      base + "routing: [{dscp: [64], group: g}]",
		"bad fallback":  base + "routing_fallback_group: nope",
	}
	for name, doc := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := Load([]byte(doc)); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestParseIPv4CIDR(t *testing.T) {
	n, err := ParseIPv4CIDR("10.1.2.3")
	if err != nil {
		t.Fatal(err)
	}
	if ones, bits := n.Mask.Size(); ones != 32 || bits != 32 {
		t.Errorf("single host mask = %d/%d", ones, bits)
	}
	if !n.Contains([]byte{10, 1, 2, 3}) {
		t.Error("single host does not contain its address")
	}

	n, err = ParseIPv4CIDR("10.0.0.0/8")
	if err != nil {
		t.Fatal(err)
	}
	if !n.Contains([]byte{10, 9, 8, 7}) {
		t.Error("cidr does not contain address")
	}

	for _, bad := range []string{"", "nope", "2001:db8::1", "2001:db8::/32"} {
		if _, err := ParseIPv4CIDR(bad); err == nil {
			t.Errorf("ParseIPv4CIDR(%q) did not fail", bad)
		}
	}
}

const testKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" // base64 of 32 zero bytes

func TestWireGuardConfig(t *testing.T) {
	doc := fmt.Sprintf(`
upstreams:
  - {name: wg, type: wireguard, interface: wg0}
wireguard:
  - interface: wg0
    private_key: %s
    address: ["10.74.230.195/32"]
    peers:
      - public_key: %s
        endpoint: 198.51.100.1:51820
        allowed_ips: ["0.0.0.0/0"]
        persistent_keepalive: 25
    route: {table: 51820, rule_priority: 1000}
`, testKey, testKey)

	cfg, err := Load([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.WireGuard) != 1 {
		t.Fatalf("wireguard tunnels = %d", len(cfg.WireGuard))
	}
	wg := cfg.WireGuard[0]
	if wg.Interface != "wg0" || len(wg.Peers) != 1 || wg.Route.Table != 51820 {
		t.Fatalf("unexpected tunnel: %+v", wg)
	}
}

func TestWireGuardInvalid(t *testing.T) {
	base := "upstreams: [{name: wg, type: wireguard, interface: wg0}]\n"
	tunnel := func(body string) string {
		return base + "wireguard:\n  - interface: wg0\n" + body
	}
	good := fmt.Sprintf("    private_key: %s\n    address: [\"10.0.0.1/32\"]\n    peers: [{public_key: %s, endpoint: \"1.2.3.4:51820\", allowed_ips: [\"0.0.0.0/0\"]}]\n", testKey, testKey)

	tests := map[string]string{
		"bad private key": tunnel(strings.Replace(good, testKey, "nope", 1)),
		"no address":      tunnel(fmt.Sprintf("    private_key: %s\n    peers: [{public_key: %s, endpoint: \"1.2.3.4:51820\", allowed_ips: [\"0.0.0.0/0\"]}]\n", testKey, testKey)),
		"ipv6 only":       tunnel(fmt.Sprintf("    private_key: %s\n    address: [\"fc00::1/128\"]\n    peers: [{public_key: %s, endpoint: \"1.2.3.4:51820\", allowed_ips: [\"0.0.0.0/0\"]}]\n", testKey, testKey)),
		"no peers":        tunnel(fmt.Sprintf("    private_key: %s\n    address: [\"10.0.0.1/32\"]\n", testKey)),
		"bad endpoint":    tunnel(fmt.Sprintf("    private_key: %s\n    address: [\"10.0.0.1/32\"]\n    peers: [{public_key: %s, endpoint: nope, allowed_ips: [\"0.0.0.0/0\"]}]\n", testKey, testKey)),
		"bad allowed ip":  tunnel(fmt.Sprintf("    private_key: %s\n    address: [\"10.0.0.1/32\"]\n    peers: [{public_key: %s, endpoint: \"1.2.3.4:51820\", allowed_ips: [nope]}]\n", testKey, testKey)),
		"main table":      tunnel(fmt.Sprintf("    private_key: %s\n    address: [\"10.0.0.1/32\"]\n    peers: [{public_key: %s, endpoint: \"1.2.3.4:51820\", allowed_ips: [\"0.0.0.0/0\"]}]\n    route: {table: 254, rule_priority: 1000}\n", testKey, testKey)),
		"bad priority":    tunnel(fmt.Sprintf("    private_key: %s\n    address: [\"10.0.0.1/32\"]\n    peers: [{public_key: %s, endpoint: \"1.2.3.4:51820\", allowed_ips: [\"0.0.0.0/0\"]}]\n    route: {table: 51820, rule_priority: 40000}\n", testKey, testKey)),
	}
	for name, doc := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := Load([]byte(doc)); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestWireGuardNameAndInterfaceDefaults(t *testing.T) {
	peer := fmt.Sprintf(`peers: [{public_key: %s, endpoint: "1.2.3.4:51820", allowed_ips: ["0.0.0.0/0"]}]`, testKey)

	// name only: interface follows the name
	cfg, err := Load([]byte(fmt.Sprintf(`
upstreams: [{name: wg, type: wireguard, interface: wg-test}]
wireguard:
  - name: wg-test
    private_key: %s
    address: ["10.0.0.1/32"]
    %s
`, testKey, peer)))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.WireGuard[0].Interface; got != "wg-test" {
		t.Fatalf("interface = %q, want wg-test", got)
	}
	if got := cfg.WireGuard[0].Peers[0].Keepalive(); got != DefaultPersistentKeepalive {
		t.Fatalf("keepalive = %d, want default %d", got, DefaultPersistentKeepalive)
	}

	// interface only: name follows the interface
	cfg, err = Load([]byte(fmt.Sprintf(`
upstreams: [{name: wg, type: wireguard, interface: wg0}]
wireguard:
  - interface: wg0
    private_key: %s
    address: ["10.0.0.1/32"]
    %s
`, testKey, peer)))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.WireGuard[0].Name; got != "wg0" {
		t.Fatalf("name = %q, want wg0", got)
	}

	// route is enabled by default with automatic values
	// (see internal/wireguard for the allocation test)

	// too long name without an explicit interface
	long := strings.Repeat("a", 20)
	if _, err := Load([]byte(fmt.Sprintf(`
upstreams: [{name: wg, type: wireguard, interface: wg0}]
wireguard:
  - name: %s
    private_key: %s
    address: ["10.0.0.1/32"]
    %s
`, long, testKey, peer))); err == nil {
		t.Fatal("expected an error for a too long derived interface name")
	}
}

func TestAdminTLS(t *testing.T) {
	on, off := true, false
	tests := []struct {
		name string
		host string
		tls  *bool
		cert string
		want bool
	}{
		{"auto localhost", "127.0.0.1", nil, "", false},
		{"auto lan", "0.0.0.0", nil, "", true},
		{"auto public", "192.0.2.1", nil, "", true},
		{"forced off", "0.0.0.0", &off, "", false},
		{"forced on", "127.0.0.1", &on, "", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := AdminConfig{TLS: tt.tls, TLSCert: tt.cert}
			if got := a.TLSEnabled(tt.host); got != tt.want {
				t.Fatalf("TLSEnabled(%q) = %v, want %v", tt.host, got, tt.want)
			}
		})
	}

	if !(AdminConfig{TLS: &off, TLSCert: "c", TLSKey: "k"}).TLSEnabled("127.0.0.1") {
		t.Fatal("an explicit certificate should enable TLS")
	}
	if _, err := Load([]byte(minimal + "admin: {listen: '127.0.0.1:9090', tls_cert: /tmp/c.pem}\n")); err == nil {
		t.Fatal("expected an error for tls_cert without tls_key")
	}
	if _, err := Load([]byte(minimal + "admin: {tls_cert: /tmp/c.pem, tls_key: /tmp/k.pem}\n")); err == nil {
		t.Fatal("expected an error for TLS without a listener")
	}
}

func TestMarshalOmitsUnset(t *testing.T) {
	cfg, err := Load([]byte(minimal))
	if err != nil {
		t.Fatal(err)
	}
	out, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, unwanted := range []string{
		"health: null", "enabled: null", `url: ""`, `interface: ""`,
		`type: ""`, `group: ""`, `routing_fallback_group: ""`,
		`token: ""`, `readonly_token: ""`, "mtu: 0", "listen_port: 0",
		"weight:", "priority:", "udp_mode:",
	} {
		if strings.Contains(string(out), unwanted) {
			t.Errorf("marshaled config still contains %q", unwanted)
		}
	}
}

func TestWireGuardUpstreamInterfaceDefaultsToName(t *testing.T) {
	cfg, err := Load([]byte("upstreams: [{name: wg0, type: wireguard}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Upstreams[0].WireGuardInterface(); got != "wg0" {
		t.Fatalf("interface = %q, want wg0", got)
	}
	if _, err := Load([]byte("upstreams: [{name: this-name-is-too-long-for-an-interface, type: wireguard}]\n")); err == nil {
		t.Fatal("expected an error for a too long derived interface name")
	}
}

func TestMarshalUpstreamFlowStyle(t *testing.T) {
	cfg, err := Load([]byte(`
upstreams:
  - {name: flat, url: "socks5://h:1"}
  - name: nested
    url: "socks5://h:2"
    health: {interval: 30s}
`))
	if err != nil {
		t.Fatal(err)
	}
	out, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	if !strings.Contains(text, "- {name: flat") {
		t.Errorf("flat upstream is not in flow style:\n%s", text)
	}
	if strings.Contains(text, "- {name: nested") {
		t.Errorf("upstream with health override should stay in block style:\n%s", text)
	}
	if _, err := Load(out); err != nil {
		t.Fatalf("marshaled config does not reload: %v", err)
	}
}

func TestMarshalUDPMode(t *testing.T) {
	cfg, err := Load([]byte(minimal + "udp_mode: direct\n"))
	if err != nil {
		t.Fatal(err)
	}
	out, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "udp_mode: direct") {
		t.Fatalf("non-default udp_mode was dropped:\n%s", out)
	}

	cfg, err = Load([]byte(minimal + "udp_mode: [443]\n"))
	if err != nil {
		t.Fatal(err)
	}
	out, err = yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "- 443") {
		t.Fatalf("udp_mode port list was dropped:\n%s", out)
	}
}

func TestMarshalKeepsExplicitWeight(t *testing.T) {
	cfg, err := Load([]byte(`
upstreams:
  - {name: a, url: "socks5://h:1", weight: 3, priority: 2}
`))
	if err != nil {
		t.Fatal(err)
	}
	out, err := yaml.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "weight: 3") || !strings.Contains(string(out), "priority: 2") {
		t.Fatalf("explicit values were dropped:\n%s", out)
	}
}

func TestUDPMode(t *testing.T) {
	cfg, err := Load([]byte(minimal))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.UDPMode.All || len(cfg.UDPMode.Ports) != 0 {
		t.Fatalf("default udp mode = %+v, want drop all", cfg.UDPMode)
	}

	cfg, err = Load([]byte(minimal + "udp_mode: direct\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.UDPMode.All || len(cfg.UDPMode.Ports) != 0 {
		t.Fatalf("direct mode = %+v", cfg.UDPMode)
	}

	cfg, err = Load([]byte(minimal + "udp_mode: [443, 53]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.UDPMode.All || len(cfg.UDPMode.Ports) != 2 || cfg.UDPMode.Ports[0] != 443 {
		t.Fatalf("port mode = %+v", cfg.UDPMode)
	}

	for _, bad := range []string{"udp_mode: [0]\n", "udp_mode: nope\n", "block_udp_ports: [443]\n", "block_all_udp: true\n"} {
		if _, err := Load([]byte(minimal + bad)); err == nil {
			t.Errorf("expected %q to be rejected", bad)
		}
	}
}

func TestICMPMode(t *testing.T) {
	const wgOnly = `
upstreams:
  - {name: wg0, type: wireguard}
`
	for _, mode := range []string{"", "direct", "drop"} {
		cfg, err := Load([]byte(minimal + "icmp_mode: " + mode + "\n"))
		if err != nil {
			t.Fatalf("mode %q: %v", mode, err)
		}
		want := mode
		if want == "" {
			want = "direct"
		}
		if got := cfg.ICMPModeValue(); got != want {
			t.Fatalf("mode %q resolved to %q", mode, got)
		}
	}
	if _, err := Load([]byte(wgOnly + "icmp_mode: tunnel\n")); err != nil {
		t.Fatal(err)
	}
	if _, err := Load([]byte(minimal + "icmp_mode: tunnel\n")); err == nil {
		t.Fatal("expected tunnel without a wireguard upstream to fail")
	}
	if _, err := Load([]byte(minimal + "icmp_mode: nope\n")); err == nil {
		t.Fatal("expected an invalid mode to fail")
	}
	if _, err := Load([]byte(minimal + "tunnel_icmp: true\n")); err == nil {
		t.Fatal("expected the legacy field to fail")
	}
}

func TestUpstreamKindInference(t *testing.T) {
	cfg, err := Load([]byte("upstreams: [{name: wg0}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Upstreams[0].Kind(); got != "wireguard" {
		t.Fatalf("kind = %q, want wireguard", got)
	}

	cfg, err = Load([]byte("upstreams: [{name: a, url: 'socks5://h:1'}]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Upstreams[0].Kind(); got != "socks5" {
		t.Fatalf("kind = %q, want socks5", got)
	}
	if _, err := Load([]byte("upstreams: [{name: a, type: socks5}]\n")); err == nil {
		t.Fatal("expected a missing url for an explicit socks5 upstream to fail")
	}
}
