// Package config defines socksgate's YAML configuration and its defaults.
package config

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// SecretPlaceholder marks redacted secrets in API responses. A submitted
// configuration may contain it, in which case the running secret is restored.
const SecretPlaceholder = "__SOCKSGATE_SECRET__" // #nosec G101 -- redaction marker, not a credential

// WireGuard defaults.
const (
	DefaultWireGuardMTU        = 1420
	DefaultPersistentKeepalive = 25
)

// Duration is a time.Duration that unmarshals from strings like "15s".
type Duration time.Duration

// Std returns the value as a time.Duration.
func (d Duration) Std() time.Duration { return time.Duration(d) }

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode {
		return fmt.Errorf("duration must be a scalar, got %s", node.Tag)
	}
	if node.Value == "" {
		*d = 0
		return nil
	}
	v, err := time.ParseDuration(node.Value)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", node.Value, err)
	}
	*d = Duration(v)
	return nil
}

// MarshalYAML implements yaml.Marshaler.
func (d Duration) MarshalYAML() (any, error) { return time.Duration(d).String(), nil }

// Config is the top level configuration document.
type Config struct {
	LogLevel string      `yaml:"log_level"`
	Admin    AdminConfig `yaml:"admin"`
	// UDPMode controls forwarded UDP: "drop", "direct" or a list of ports to
	// drop.
	UDPMode UDPMode `yaml:"udp_mode,omitempty"`
	// LegacyUDPPorts/LegacyUDPAll only exist to explain the rename.
	LegacyUDPPorts []uint16 `yaml:"block_udp_ports,omitempty"`
	LegacyUDPAll   bool     `yaml:"block_all_udp,omitempty"`
	// ICMPMode is "direct" (default), "drop" or "tunnel". Tunnel sends echo
	// requests through WireGuard upstreams.
	ICMPMode string `yaml:"icmp_mode,omitempty"`
	// LegacyTunnelICMP only exists to explain the rename.
	LegacyTunnelICMP *bool `yaml:"tunnel_icmp,omitempty"`
	// Routing selects upstream groups by source, destination, domain or port.
	Routing []RouteConfig `yaml:"routing,omitempty"`
	// WireGuard tunnels managed by socksgate (created and deleted by it).
	WireGuard []WireGuardConfig `yaml:"wireguard,omitempty"`
	// RoutingFallbackGroup is used when a matched group has no usable
	// upstream. Empty means "all upstreams".
	RoutingFallbackGroup string           `yaml:"routing_fallback_group,omitempty"`
	Sniff                SniffConfig      `yaml:"sniff"`
	Upstreams            []UpstreamConfig `yaml:"upstreams"`
	Balancing            BalancingConfig  `yaml:"balancing"`
	// LegacySelection only exists to explain the rename from `selection`.
	LegacySelection *BalancingConfig `yaml:"selection,omitempty"`
	Health          HealthConfig     `yaml:"health"`
	Relay           RelayConfig      `yaml:"relay"`
}

// UDPMode controls forwarded UDP traffic.
type UDPMode struct {
	// All drops every forwarded UDP packet.
	All bool
	// Ports are dropped while other UDP passes.
	Ports []uint16
}

// UnmarshalYAML accepts "drop", "direct" or a list of ports.
func (m *UDPMode) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.ScalarNode:
		switch node.Value {
		case "drop":
			m.All, m.Ports = true, nil
		case "direct":
			m.All, m.Ports = false, nil
		default:
			return fmt.Errorf("udp_mode %q is not drop/direct or a list of ports", node.Value)
		}
	case yaml.SequenceNode:
		var ports []uint16
		if err := node.Decode(&ports); err != nil {
			return err
		}
		m.All, m.Ports = false, ports
	default:
		return fmt.Errorf("udp_mode must be drop, direct or a list of ports")
	}
	return nil
}

// IsZero reports whether the mode is the default (drop all), so it is omitted
// from the YAML document.
func (m UDPMode) IsZero() bool { return m.All && len(m.Ports) == 0 }

// MarshalYAML writes the compact form.
func (m UDPMode) MarshalYAML() (any, error) {
	if m.All {
		return "drop", nil
	}
	if len(m.Ports) > 0 {
		return m.Ports, nil
	}
	return "direct", nil
}

// ICMPModeValue returns the effective ICMP mode (empty means direct).
func (c *Config) ICMPModeValue() string {
	if c.ICMPMode == "" {
		return "direct"
	}
	return c.ICMPMode
}

// SlogLevel returns the configured log level.
func (c *Config) SlogLevel() slog.Level {
	switch c.LogLevel {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// AdminConfig controls the optional HTTP API and web UI.
type AdminConfig struct {
	// Listen is the HTTP address, e.g. "127.0.0.1:9090". Empty disables it.
	Listen string `yaml:"listen"`
	// Token is an optional bearer token required for /api and /metrics.
	Token string `yaml:"token,omitempty"`
	// ReadonlyToken is an optional bearer token that only grants access to
	// the read-only monitoring endpoints (status, upstreams, flows, monitor
	// and Prometheus metrics). It requires Token to be set.
	ReadonlyToken string `yaml:"readonly_token,omitempty"`
	// GUI controls whether the web UI is served at /. It defaults to true.
	GUI *bool `yaml:"gui,omitempty"`
	// TLS switches HTTPS. Nil means auto: HTTPS when listening on a
	// non-loopback address. Ignored when tls_cert/tls_key are set.
	TLS *bool `yaml:"tls,omitempty"`
	// TLSCert and TLSKey enable HTTPS with an existing certificate.
	TLSCert string `yaml:"tls_cert,omitempty"`
	TLSKey  string `yaml:"tls_key,omitempty"`
}

// TLSEnabled reports whether the admin server should use HTTPS for the
// given listen host. Without an explicit certificate a self-signed one is
// generated in memory.
func (a AdminConfig) TLSEnabled(host string) bool {
	if a.TLSCert != "" && a.TLSKey != "" {
		return true
	}
	if a.TLS != nil {
		return *a.TLS
	}
	if host == "" || host == "localhost" {
		return false
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return false
	}
	return true
}

// GUIEnabled reports whether the web UI should be served.
func (a AdminConfig) GUIEnabled() bool { return a.GUI == nil || *a.GUI }

// SniffConfig controls host-name recovery (TLS SNI / HTTP Host) for
// transparently intercepted flows. The recovered name is sent to the upstream
// SOCKS5 provider, which resolves it.
type SniffConfig struct {
	Enabled  bool     `yaml:"enabled"`
	Timeout  Duration `yaml:"timeout"`
	MaxBytes int      `yaml:"max_bytes"`
}

// UpstreamConfig describes one upstream transport: a SOCKS5 proxy or a
// WireGuard interface.
type UpstreamConfig struct {
	Name string `yaml:"name"`
	// Type is "socks5" (default) or "wireguard".
	Type string `yaml:"type,omitempty"`
	// URL is the SOCKS5 URL for type socks5, e.g.
	// socks5://user:pass@proxy.example.com:1080
	URL string `yaml:"url,omitempty"`
	// Interface is the WireGuard interface for type wireguard (e.g. wg0).
	// For type socks5 it optionally binds the connection to the SOCKS5
	// server to that interface, so the proxy is reached through the tunnel.
	Interface string `yaml:"interface,omitempty"`
	// Weight is the relative share when load balancing (default 1).
	Weight int `yaml:"weight,omitempty"`
	// Priority groups upstreams: lower values are used first, higher values
	// act as failover/fallback (default 0).
	Priority int `yaml:"priority,omitempty"`
	// Group places the upstream in a routing group.
	Group  string        `yaml:"group,omitempty"`
	Health *HealthConfig `yaml:"health,omitempty"`
}

// Kind returns the transport type: the explicit type, socks5 when a URL is
// set, and wireguard otherwise.
func (u UpstreamConfig) Kind() string {
	if u.Type != "" {
		return u.Type
	}
	if u.URL != "" {
		return "socks5"
	}
	return "wireguard"
}

// MarshalYAML hides a weight that is equivalent to the default (1) and uses
// flow style for flat entries. Entries with nested health overrides stay in
// block style, which is much easier to read.
func (u UpstreamConfig) MarshalYAML() (any, error) {
	type plain UpstreamConfig
	out := plain(u)
	if out.Weight <= 1 {
		out.Weight = 0
	}
	node := &yaml.Node{}
	if err := node.Encode(out); err != nil {
		return nil, err
	}
	if u.Health == nil {
		node.Style = yaml.FlowStyle
	}
	return node, nil
}

// WireGuardInterface returns the interface used by a wireguard upstream: the
// explicit interface, or the upstream name when it is omitted.
func (u UpstreamConfig) WireGuardInterface() string {
	if u.Interface != "" {
		return u.Interface
	}
	return u.Name
}

// WireGuardConfig describes a WireGuard interface that socksgate creates and
// owns. Interfaces listed here are deleted again on shutdown.
type WireGuardConfig struct {
	// Name is the logical tunnel name. It is also used as the interface name
	// unless Interface is set.
	Name string `yaml:"name"`
	// Interface is the Linux interface name (max 15 characters). It defaults
	// to Name.
	Interface string `yaml:"interface,omitempty"`
	// PrivateKey is a base64 WireGuard private key.
	PrivateKey string `yaml:"private_key"`
	// Address is one or more CIDR addresses, at least one IPv4.
	Address []string `yaml:"address"`
	// MTU defaults to DefaultWireGuardMTU (1420).
	MTU int `yaml:"mtu,omitempty"`
	// ListenPort is the local UDP port (0 = kernel-chosen).
	ListenPort int `yaml:"listen_port,omitempty"`
	// Peers are the remote WireGuard endpoints.
	Peers []WireGuardPeer `yaml:"peers"`
	// Route installs a policy route for this interface. It is enabled by
	// default; table and rule priority are allocated automatically when 0.
	Route *TunnelRoute `yaml:"route,omitempty"`
}

// MarshalYAML hides the interface name when it is just the tunnel name.
func (w WireGuardConfig) MarshalYAML() (any, error) {
	type plain WireGuardConfig
	out := plain(w)
	if out.Interface == out.Name {
		out.Interface = ""
	}
	return out, nil
}

// WireGuardPeer is one WireGuard peer.
type WireGuardPeer struct {
	PublicKey    string `yaml:"public_key"`
	PresharedKey string `yaml:"preshared_key,omitempty"`
	Endpoint     string `yaml:"endpoint"`
	// AllowedIPs defaults to a full tunnel (0.0.0.0/0, ::/0).
	AllowedIPs []string `yaml:"allowed_ips,omitempty"`
	// PersistentKeepalive defaults to DefaultPersistentKeepalive; set 0 to
	// disable it.
	PersistentKeepalive *int `yaml:"persistent_keepalive,omitempty"`
}

// TunnelRoute installs a default route in a dedicated table plus an oif rule,
// so only sockets bound to the interface use the tunnel.
type TunnelRoute struct {
	// Enabled defaults to true.
	Enabled *bool `yaml:"enabled,omitempty"`
	// Table defaults to an automatically allocated table.
	Table int `yaml:"table,omitempty"`
	// RulePriority defaults to an automatically allocated priority.
	RulePriority int `yaml:"rule_priority,omitempty"`
}

// IsEnabled reports whether the policy route should be installed.
func (r TunnelRoute) IsEnabled() bool { return r.Enabled == nil || *r.Enabled }

// Keepalive returns the effective persistent keepalive for a peer.
func (p WireGuardPeer) Keepalive() int {
	if p.PersistentKeepalive == nil {
		return DefaultPersistentKeepalive
	}
	return *p.PersistentKeepalive
}

// RouteConfig selects an upstream group for matching traffic. Within a rule
// the fields are ANDed; multiple values in one field are ORed. The first
// matching rule wins.
type RouteConfig struct {
	// Src matches the client address (IP or CIDR).
	Src []string `yaml:"src,omitempty"`
	// Dst matches the original destination (IP or CIDR).
	Dst []string `yaml:"dst,omitempty"`
	// Domains matches the sniffed host name by label suffix.
	Domains []string `yaml:"domains,omitempty"`
	// Ports matches the destination TCP port.
	Ports []uint16 `yaml:"ports,omitempty"`
	// DSCP matches the IPv4 DSCP value (0-63), e.g. set by a firewall.
	DSCP []uint8 `yaml:"dscp,omitempty"`
	// Group is the upstream group to use.
	Group string `yaml:"group"`
	// Override ignores priority tiers within the selected group.
	Override bool `yaml:"override,omitempty"`
}

// HealthConfig controls upstream health checking. Zero values inherit from
// the global health section (or built-in defaults).
type HealthConfig struct {
	Enabled          *bool    `yaml:"enabled,omitempty"`
	Interval         Duration `yaml:"interval"`
	Timeout          Duration `yaml:"timeout"`
	Probe            string   `yaml:"probe"` // tcp, socks5, connect
	Target           string   `yaml:"target"`
	FailThreshold    int      `yaml:"fail_threshold"`
	SuccessThreshold int      `yaml:"success_threshold"`
}

// BalancingConfig controls how an upstream is chosen.
type BalancingConfig struct {
	Strategy       string   `yaml:"strategy"` // weighted_random, round_robin, least_latency, sticky
	MaxAttempts    int      `yaml:"max_attempts"`
	AllowUnhealthy bool     `yaml:"allow_unhealthy"`
	StickyTTL      Duration `yaml:"sticky_ttl"`
}

// RelayConfig controls connection handling.
type RelayConfig struct {
	DialTimeout Duration `yaml:"dial_timeout"`
	IdleTimeout Duration `yaml:"idle_timeout"`
}

// Default returns a configuration with all defaults applied.
func Default() Config {
	return Config{
		LogLevel: "info",
		UDPMode:  UDPMode{All: true},
		Sniff: SniffConfig{
			Enabled:  false,
			Timeout:  Duration(100 * time.Millisecond),
			MaxBytes: 4096,
		},
		Balancing: BalancingConfig{
			Strategy:    "weighted_random",
			MaxAttempts: 3,
			StickyTTL:   Duration(10 * time.Minute),
		},
		Health: HealthConfig{
			Interval:         Duration(15 * time.Second),
			Timeout:          Duration(5 * time.Second),
			Probe:            "tcp",
			Target:           "9.9.9.9:443",
			FailThreshold:    3,
			SuccessThreshold: 2,
		},
		Relay: RelayConfig{
			DialTimeout: Duration(10 * time.Second),
		},
	}
}

// Load parses YAML into a defaulted Config and validates it.
func Load(data []byte) (*Config, error) {
	cfg := Default()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	cfg.normalize()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// normalize fills derived values that are not written in the document.
func (c *Config) normalize() {
	for i := range c.WireGuard {
		wg := &c.WireGuard[i]
		if wg.Name == "" {
			wg.Name = wg.Interface
		}
		if wg.Interface == "" {
			wg.Interface = wg.Name
		}
	}
}

// Validate checks the configuration for obvious mistakes.
func (c *Config) Validate() error {
	switch c.LogLevel {
	case "", "debug", "info", "warn", "error":
	default:
		return fmt.Errorf("log_level %q is not one of debug/info/warn/error", c.LogLevel)
	}

	if c.Admin.Listen != "" {
		if _, _, err := net.SplitHostPort(c.Admin.Listen); err != nil {
			return fmt.Errorf("admin.listen: invalid address %q: %w", c.Admin.Listen, err)
		}
	}
	if (c.Admin.TLSCert == "") != (c.Admin.TLSKey == "") {
		return fmt.Errorf("admin.tls_cert and admin.tls_key must be set together")
	}
	if c.Admin.TLSCert != "" && c.Admin.Listen == "" {
		return fmt.Errorf("admin.tls_cert requires admin.listen")
	}
	if c.Admin.ReadonlyToken != "" && c.Admin.Token == "" {
		return fmt.Errorf("admin.readonly_token requires admin.token")
	}

	if len(c.Upstreams) == 0 {
		return fmt.Errorf("at least one upstream is required")
	}
	seen := map[string]bool{}
	for i, u := range c.Upstreams {
		if u.Name == "" {
			return fmt.Errorf("upstreams[%d]: name is required", i)
		}
		if seen[u.Name] {
			return fmt.Errorf("upstreams[%d]: duplicate name %q", i, u.Name)
		}
		seen[u.Name] = true
		if u.Weight < 0 {
			return fmt.Errorf("upstream %q: weight must not be negative", u.Name)
		}
		if u.Priority < 0 {
			return fmt.Errorf("upstream %q: priority must not be negative", u.Name)
		}

		switch u.Kind() {
		case "socks5":
			if u.URL == "" {
				return fmt.Errorf("upstream %q: url is required for SOCKS5 upstreams", u.Name)
			}
			parsed, err := url.Parse(u.URL)
			if err != nil {
				return fmt.Errorf("upstream %q: invalid url: %w", u.Name, err)
			}
			switch parsed.Scheme {
			case "socks5", "socks5h":
			default:
				return fmt.Errorf("upstream %q: scheme must be socks5 or socks5h, got %q", u.Name, parsed.Scheme)
			}
			if parsed.Hostname() == "" || parsed.Port() == "" {
				return fmt.Errorf("upstream %q: url must contain host and port", u.Name)
			}
		case "wireguard":
			iface := u.WireGuardInterface()
			if len(iface) > 15 || strings.ContainsAny(iface, " /") || iface == "lo" {
				return fmt.Errorf("upstream %q: invalid wireguard interface %q (max 15 characters; set interface explicitly)", u.Name, iface)
			}
			if u.URL != "" {
				return fmt.Errorf("upstream %q: url is not valid for type wireguard", u.Name)
			}
			if h := c.HealthFor(u); h.Probe == "socks5" {
				return fmt.Errorf("upstream %q: the socks5 health probe is not valid for wireguard", u.Name)
			}
		default:
			return fmt.Errorf("upstream %q: type must be socks5 or wireguard, got %q", u.Name, u.Kind())
		}

		if err := c.HealthFor(u).Validate(u.Name); err != nil {
			return err
		}
	}

	if len(c.LegacyUDPPorts) > 0 || c.LegacyUDPAll {
		return fmt.Errorf("block_udp_ports/block_all_udp were replaced by udp_mode: drop|direct|[ports]")
	}
	for _, port := range c.UDPMode.Ports {
		if port == 0 {
			return fmt.Errorf("udp_mode: 0 is not a port")
		}
	}

	if err := c.validateWireGuard(); err != nil {
		return err
	}

	if c.LegacyTunnelICMP != nil {
		return fmt.Errorf("tunnel_icmp was replaced by icmp_mode: direct|drop|tunnel")
	}
	switch c.ICMPMode {
	case "", "direct", "drop", "tunnel":
	default:
		return fmt.Errorf("icmp_mode %q is not one of direct/drop/tunnel", c.ICMPMode)
	}
	if c.ICMPModeValue() == "tunnel" {
		hasTunnel := len(c.WireGuard) > 0
		for _, u := range c.Upstreams {
			if u.Type == "wireguard" || u.Interface != "" {
				hasTunnel = true
			}
		}
		if !hasTunnel {
			return fmt.Errorf("icmp_mode: tunnel requires a wireguard upstream or a managed wireguard tunnel")
		}
	}

	groups := make(map[string]bool)
	for _, u := range c.Upstreams {
		if u.Group != "" {
			groups[u.Group] = true
		}
	}
	for i, rt := range c.Routing {
		if len(rt.Src) == 0 && len(rt.Dst) == 0 && len(rt.Domains) == 0 && len(rt.Ports) == 0 && len(rt.DSCP) == 0 {
			return fmt.Errorf("routing[%d]: at least one of src/dst/domains/ports/dscp is required", i)
		}
		if rt.Group == "" {
			return fmt.Errorf("routing[%d]: group is required", i)
		}
		if !groups[rt.Group] {
			return fmt.Errorf("routing[%d]: no upstream uses group %q", i, rt.Group)
		}
		for _, v := range rt.Src {
			if _, err := ParseIPv4CIDR(v); err != nil {
				return fmt.Errorf("routing[%d].src: %w", i, err)
			}
		}
		for _, v := range rt.Dst {
			if _, err := ParseIPv4CIDR(v); err != nil {
				return fmt.Errorf("routing[%d].dst: %w", i, err)
			}
		}
		for _, d := range rt.Domains {
			if strings.TrimSpace(d) == "" {
				return fmt.Errorf("routing[%d].domains: empty domain", i)
			}
		}
		for _, port := range rt.Ports {
			if port == 0 {
				return fmt.Errorf("routing[%d].ports: port must not be zero", i)
			}
		}
		for _, dscp := range rt.DSCP {
			if dscp > 63 {
				return fmt.Errorf("routing[%d].dscp: %d is outside 0-63", i, dscp)
			}
		}
	}
	if c.RoutingFallbackGroup != "" && !groups[c.RoutingFallbackGroup] {
		return fmt.Errorf("routing_fallback_group %q has no upstream", c.RoutingFallbackGroup)
	}

	if c.LegacySelection != nil {
		return fmt.Errorf("`selection` was renamed to `balancing`")
	}

	switch c.Balancing.Strategy {
	case "weighted_random", "round_robin", "least_latency", "sticky":
	default:
		return fmt.Errorf("balancing.strategy %q is not one of weighted_random/round_robin/least_latency/sticky", c.Balancing.Strategy)
	}
	if c.Balancing.Strategy == "sticky" && c.Balancing.StickyTTL.Std() <= 0 {
		return fmt.Errorf("selection.sticky_ttl must be positive when using the sticky strategy")
	}
	if c.Balancing.MaxAttempts < 1 {
		return fmt.Errorf("selection.max_attempts must be at least 1")
	}
	if c.Relay.DialTimeout.Std() <= 0 {
		return fmt.Errorf("relay.dial_timeout must be positive")
	}
	if c.Sniff.Enabled {
		if c.Sniff.Timeout.Std() <= 0 {
			return fmt.Errorf("sniff.timeout must be positive")
		}
		if c.Sniff.MaxBytes < 64 || c.Sniff.MaxBytes > 65535 {
			return fmt.Errorf("sniff.max_bytes must be between 64 and 65535")
		}
	}

	return c.Health.Validate("global health")
}

func validWireGuardKey(s string) bool {
	if s == SecretPlaceholder {
		return true // restored from the running configuration
	}
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == 32
}

func (c *Config) validateWireGuard() error {
	seenIface := map[string]bool{}
	seenTable := map[int]bool{}
	seenPriority := map[int]bool{}

	seenName := map[string]bool{}
	for i, wg := range c.WireGuard {
		owner := fmt.Sprintf("wireguard[%d] (%s)", i, wg.Name)
		if wg.Name == "" || len(wg.Name) > 64 || strings.ContainsAny(wg.Name, " /") {
			return fmt.Errorf("%s: invalid tunnel name", owner)
		}
		if seenName[wg.Name] {
			return fmt.Errorf("%s: duplicate tunnel name", owner)
		}
		seenName[wg.Name] = true
		if wg.Interface == "" || len(wg.Interface) > 15 || strings.ContainsAny(wg.Interface, " /") || wg.Interface == "lo" {
			return fmt.Errorf("%s: invalid interface name %q (max 15 characters; set interface explicitly for long names)", owner, wg.Interface)
		}
		if seenIface[wg.Interface] {
			return fmt.Errorf("%s: duplicate interface", owner)
		}
		seenIface[wg.Interface] = true

		if !validWireGuardKey(wg.PrivateKey) {
			return fmt.Errorf("%s: private_key must be base64-encoded 32 bytes", owner)
		}
		if len(wg.Address) == 0 {
			return fmt.Errorf("%s: at least one address is required", owner)
		}
		hasIPv4 := false
		for _, a := range wg.Address {
			ip, _, err := net.ParseCIDR(a)
			if err != nil {
				return fmt.Errorf("%s: invalid address %q: %w", owner, a, err)
			}
			if ip.To4() != nil {
				hasIPv4 = true
			}
		}
		if !hasIPv4 {
			return fmt.Errorf("%s: at least one IPv4 address is required", owner)
		}
		if wg.MTU < 0 || wg.MTU > 65535 {
			return fmt.Errorf("%s: invalid mtu %d", owner, wg.MTU)
		}
		if wg.ListenPort < 0 || wg.ListenPort > 65535 {
			return fmt.Errorf("%s: invalid listen_port %d", owner, wg.ListenPort)
		}
		if len(wg.Peers) == 0 {
			return fmt.Errorf("%s: at least one peer is required", owner)
		}
		for j, peer := range wg.Peers {
			if !validWireGuardKey(peer.PublicKey) {
				return fmt.Errorf("%s: peers[%d].public_key must be base64-encoded 32 bytes", owner, j)
			}
			if peer.PresharedKey != "" && !validWireGuardKey(peer.PresharedKey) {
				return fmt.Errorf("%s: peers[%d].preshared_key must be base64-encoded 32 bytes", owner, j)
			}
			if _, _, err := net.SplitHostPort(peer.Endpoint); err != nil {
				return fmt.Errorf("%s: peers[%d].endpoint %q must be host:port", owner, j, peer.Endpoint)
			}
			for _, cidr := range peer.AllowedIPs {
				if _, _, err := net.ParseCIDR(cidr); err != nil {
					return fmt.Errorf("%s: peers[%d].allowed_ips: %w", owner, j, err)
				}
			}
			if peer.PersistentKeepalive != nil && (*peer.PersistentKeepalive < 0 || *peer.PersistentKeepalive > 65535) {
				return fmt.Errorf("%s: peers[%d].persistent_keepalive must be 0-65535", owner, j)
			}
		}
		if r := wg.Route; r != nil && r.IsEnabled() {
			if r.Table != 0 {
				if r.Table == 253 || r.Table == 254 || r.Table == 255 {
					return fmt.Errorf("%s: route.table must not be a system table (253/254/255)", owner)
				}
				if seenTable[r.Table] {
					return fmt.Errorf("%s: route.table %d is already used", owner, r.Table)
				}
				seenTable[r.Table] = true
			}
			if r.RulePriority != 0 {
				if r.RulePriority < 1 || r.RulePriority >= 32766 {
					return fmt.Errorf("%s: route.rule_priority must be 1-32765", owner)
				}
				if seenPriority[r.RulePriority] {
					return fmt.Errorf("%s: route.rule_priority %d is already used", owner, r.RulePriority)
				}
				seenPriority[r.RulePriority] = true
			}
		}
	}
	return nil
}

// ParseIPv4CIDR accepts an IPv4 address or CIDR and returns a network.
func ParseIPv4CIDR(v string) (*net.IPNet, error) {
	v = strings.TrimSpace(v)
	if strings.Contains(v, "/") {
		ip, network, err := net.ParseCIDR(v)
		if err != nil {
			return nil, err
		}
		if ip.To4() == nil || network.IP.To4() == nil {
			return nil, fmt.Errorf("%q is not an IPv4 CIDR", v)
		}
		return network, nil
	}
	ip := net.ParseIP(v)
	if ip == nil || ip.To4() == nil {
		return nil, fmt.Errorf("%q is not an IPv4 address", v)
	}
	return &net.IPNet{IP: ip.To4(), Mask: net.CIDRMask(32, 32)}, nil
}

// HealthFor merges an upstream's health overrides with the global defaults.
func (c *Config) HealthFor(u UpstreamConfig) HealthConfig {
	if u.Health == nil {
		return c.Health
	}
	return mergeHealth(c.Health, *u.Health)
}

func mergeHealth(base, override HealthConfig) HealthConfig {
	out := base
	if override.Enabled != nil {
		out.Enabled = override.Enabled
	}
	if override.Interval != 0 {
		out.Interval = override.Interval
	}
	if override.Timeout != 0 {
		out.Timeout = override.Timeout
	}
	if override.Probe != "" {
		out.Probe = override.Probe
	}
	if override.Target != "" {
		out.Target = override.Target
	}
	if override.FailThreshold != 0 {
		out.FailThreshold = override.FailThreshold
	}
	if override.SuccessThreshold != 0 {
		out.SuccessThreshold = override.SuccessThreshold
	}
	return out
}

// Validate checks a resolved health configuration.
func (h HealthConfig) Validate(owner string) error {
	switch h.Probe {
	case "tcp", "socks5", "connect":
	default:
		return fmt.Errorf("%s: health.probe %q is not one of tcp/socks5/connect", owner, h.Probe)
	}
	if h.Interval.Std() <= 0 {
		return fmt.Errorf("%s: health.interval must be positive", owner)
	}
	if h.Timeout.Std() <= 0 {
		return fmt.Errorf("%s: health.timeout must be positive", owner)
	}
	if h.FailThreshold < 1 {
		return fmt.Errorf("%s: health.fail_threshold must be at least 1", owner)
	}
	if h.SuccessThreshold < 1 {
		return fmt.Errorf("%s: health.success_threshold must be at least 1", owner)
	}
	if h.Probe == "connect" {
		if h.Target == "" {
			return fmt.Errorf("%s: health.target is required for the connect probe", owner)
		}
		if _, _, err := net.SplitHostPort(h.Target); err != nil {
			return fmt.Errorf("%s: health.target %q must be host:port", owner, h.Target)
		}
	}
	return nil
}
