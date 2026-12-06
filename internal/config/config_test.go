package config

import (
	"strings"
	"testing"
	"time"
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
	if cfg.Selection.Strategy != "weighted_random" || cfg.Selection.MaxAttempts != 3 {
		t.Errorf("selection defaults = %+v", cfg.Selection)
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
selection:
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

func TestInvalidConfigs(t *testing.T) {
	tests := map[string]string{
		"no upstreams":           ``,
		"bad strategy":           minimal + "selection: {strategy: random}",
		"bad probe":              minimal + "health: {probe: ping}",
		"duplicate upstream":     "upstreams: [{name: a, url: 'socks5://h:1'}, {name: a, url: 'socks5://h:2'}]",
		"socks upstream no url":  "upstreams: [{name: a}]",
		"wireguard no interface": "upstreams: [{name: a, type: wireguard}]",
		"wireguard socks probe":  "upstreams: [{name: a, type: wireguard, interface: wg0, health: {probe: socks5}}]",
		"negative priority":      "upstreams: [{name: a, url: 'socks5://h:1', priority: -1}]",
	}
	for name, doc := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := Load([]byte(doc)); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}
