package upstream

import (
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// HealthOptions is the resolved health-check configuration for one endpoint.
type HealthOptions struct {
	Enabled          bool
	Interval         time.Duration
	Timeout          time.Duration
	Probe            string // tcp, socks5, connect
	Target           string // host:port for the connect probe
	FailThreshold    int
	SuccessThreshold int
}

// Upstream kinds.
const (
	KindSOCKS5    = "socks5"
	KindWireGuard = "wireguard"
)

// Endpoint is one upstream transport (SOCKS5 proxy or WireGuard interface)
// and its runtime health state.
type Endpoint struct {
	Name      string
	Kind      string
	Hostname  string // configured SOCKS5 host name (may be a FQDN)
	Server    string // SOCKS5 address as configured
	Interface string // WireGuard interface name
	// PeerEndpoint is the WireGuard peer endpoint (informational).
	PeerEndpoint string
	// addrs are pinned IP:port addresses resolved once at startup. When
	// empty, Server is resolved by the host resolver on each dial.
	addrs  []string
	Auth   *Auth
	Weight int
	// Priority groups upstreams: lower values are used first; higher values
	// are failover/fallback.
	Priority int
	// Group is used by routing rules to select this upstream.
	Group string

	Health HealthOptions

	mu           sync.RWMutex
	destMu       sync.Mutex
	destinations map[string]uint64
	bytesUp      atomic.Uint64
	bytesDown    atomic.Uint64
	healthy      bool
	checked      bool
	latency      time.Duration
	dialLatency  time.Duration
	okStreak     int
	failStreak   int
	lastCheck    time.Time
	lastError    string
	cooldown     time.Time
	checksOK     uint64
	checksFail   uint64
	dials        uint64
	dialFailure  uint64
}

const failureCooldown = 10 * time.Second

// NewEndpoint parses a socks5:// or socks5h:// URL into an Endpoint.
func NewEndpoint(name, rawURL string, weight int, health HealthOptions) (*Endpoint, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("upstream %q: %w", name, err)
	}
	if u.Scheme != "socks5" && u.Scheme != "socks5h" {
		return nil, fmt.Errorf("upstream %q: unsupported scheme %q", name, u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("upstream %q: missing host", name)
	}
	server := u.Host
	if u.Port() == "" {
		server = net.JoinHostPort(u.Hostname(), "1080")
	}
	if weight <= 0 {
		weight = 1
	}

	var auth *Auth
	if u.User != nil {
		pass, _ := u.User.Password()
		auth = &Auth{Username: u.User.Username(), Password: pass}
	}

	return &Endpoint{
		Name:     name,
		Kind:     KindSOCKS5,
		Hostname: u.Hostname(),
		Server:   server,
		Auth:     auth,
		Weight:   weight,
		Health:   health,
		healthy:  true, // optimistic until the first probe says otherwise
	}, nil
}

// NewInterfaceEndpoint creates an upstream that sends traffic through an
// already configured WireGuard (or other) network interface. wg-quick,
// NetworkManager or any other manager can own the tunnel; socksgate only binds its
// outgoing sockets to the interface.
func NewInterfaceEndpoint(name, iface string, weight int, health HealthOptions) *Endpoint {
	if weight <= 0 {
		weight = 1
	}
	return &Endpoint{
		Name:      name,
		Kind:      KindWireGuard,
		Interface: iface,
		Weight:    weight,
		Health:    health,
		healthy:   true,
	}
}

// DestinationCount is one aggregated target seen through an upstream.
type DestinationCount struct {
	Name  string `json:"name"`
	Count uint64 `json:"count"`
}

const maxDestinations = 64

// RecordDestination counts a target host used through this upstream.
func (e *Endpoint) RecordDestination(host string) {
	if host == "" {
		return
	}
	e.destMu.Lock()
	defer e.destMu.Unlock()
	if e.destinations == nil {
		e.destinations = make(map[string]uint64)
	}
	if _, ok := e.destinations[host]; !ok && len(e.destinations) >= maxDestinations {
		var minKey string
		min := ^uint64(0)
		for k, v := range e.destinations {
			if v < min {
				min, minKey = v, k
			}
		}
		delete(e.destinations, minKey)
	}
	e.destinations[host]++
}

func (e *Endpoint) topDestinations() []DestinationCount {
	e.destMu.Lock()
	defer e.destMu.Unlock()
	out := make([]DestinationCount, 0, len(e.destinations))
	for k, v := range e.destinations {
		out = append(out, DestinationCount{Name: k, Count: v})
	}
	slices.SortFunc(out, func(a, b DestinationCount) int {
		if a.Count != b.Count {
			if a.Count > b.Count {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	if len(out) > 5 {
		out = out[:5]
	}
	return out
}

// RecordBytes adds relayed byte counts to this endpoint.
func (e *Endpoint) RecordBytes(up, down int64) {
	if up > 0 {
		e.bytesUp.Add(uint64(up))
	}
	if down > 0 {
		e.bytesDown.Add(uint64(down))
	}
}

// PinAddresses fixes the upstream to the given IP:port addresses. It must be
// called before the endpoint is used.
func (e *Endpoint) PinAddresses(addrs []string) {
	e.addrs = append([]string(nil), addrs...)
}

// Healthy reports whether the endpoint is currently considered usable.
func (e *Endpoint) Healthy() bool {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.healthy && time.Now().After(e.cooldown)
}

// Latency returns the smoothed probe latency (zero if unknown).
func (e *Endpoint) Latency() time.Duration {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.latency
}

// recordCheck applies one health probe result.
func (e *Endpoint) recordCheck(ok bool, d time.Duration, err error, opts HealthOptions) (changed bool, healthy bool) {
	e.mu.Lock()
	defer e.mu.Unlock()

	wasHealthy := e.healthy
	e.checked = true
	e.lastCheck = time.Now()

	if ok {
		e.checksOK++
		e.okStreak++
		e.failStreak = 0
		e.lastError = ""
		if d > 0 {
			if e.latency == 0 {
				e.latency = d
			} else {
				e.latency = (e.latency*7 + d*3) / 10
			}
		}
		if !e.healthy && e.okStreak >= opts.SuccessThreshold {
			e.healthy = true
		}
	} else {
		e.checksFail++
		e.failStreak++
		e.okStreak = 0
		if err != nil {
			e.lastError = err.Error()
		}
		if e.healthy && e.failStreak >= opts.FailThreshold {
			e.healthy = false
		}
	}
	return wasHealthy != e.healthy, e.healthy
}

// recordDial applies the result of a user-data connection attempt and its
// duration.
func (e *Endpoint) recordDial(ok bool, err error, d time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if ok {
		e.dials++
		e.cooldown = time.Time{}
		if d > 0 {
			if e.dialLatency == 0 {
				e.dialLatency = d
			} else {
				e.dialLatency = (e.dialLatency*7 + d*3) / 10
			}
		}
		return
	}
	e.dialFailure++
	if err != nil {
		e.lastError = err.Error()
	}
	e.cooldown = time.Now().Add(failureCooldown)
}

// Snapshot is a point-in-time view of an endpoint for status output.
type Snapshot struct {
	Name            string             `json:"name"`
	Kind            string             `json:"kind"`
	Hostname        string             `json:"hostname,omitempty"`
	Server          string             `json:"server,omitempty"`
	Addresses       []string           `json:"addresses,omitempty"`
	Interface       string             `json:"interface,omitempty"`
	PeerEndpoint    string             `json:"peer_endpoint,omitempty"`
	Weight          int                `json:"weight"`
	Priority        int                `json:"priority"`
	Group           string             `json:"group,omitempty"`
	Healthy         bool               `json:"healthy"`
	Checked         bool               `json:"checked"`
	LatencyMS       float64            `json:"latency_ms"`
	DialLatencyMS   float64            `json:"dial_latency_ms"`
	TopDestinations []DestinationCount `json:"top_destinations,omitempty"`
	LastCheck       string             `json:"last_check,omitempty"`
	LastError       string             `json:"last_error,omitempty"`
	BytesUp         uint64             `json:"bytes_up"`
	BytesDown       uint64             `json:"bytes_down"`
	ChecksOK        uint64             `json:"checks_ok"`
	ChecksFail      uint64             `json:"checks_failed"`
	Dials           uint64             `json:"dials"`
	DialFailure     uint64             `json:"dial_failures"`
}

// Snapshot returns a copy of the endpoint state.
func (e *Endpoint) Snapshot() Snapshot {
	e.mu.RLock()
	defer e.mu.RUnlock()
	s := Snapshot{
		Name:            e.Name,
		Kind:            e.Kind,
		Hostname:        e.Hostname,
		Server:          e.Server,
		Addresses:       append([]string(nil), e.addrs...),
		Interface:       e.Interface,
		PeerEndpoint:    e.PeerEndpoint,
		Weight:          e.Weight,
		Priority:        e.Priority,
		Group:           e.Group,
		Healthy:         e.healthy,
		Checked:         e.checked,
		LatencyMS:       float64(e.latency.Microseconds()) / 1000,
		DialLatencyMS:   float64(e.dialLatency.Microseconds()) / 1000,
		TopDestinations: e.topDestinations(),
		LastError:       e.lastError,
		BytesUp:         e.bytesUp.Load(),
		BytesDown:       e.bytesDown.Load(),
		ChecksOK:        e.checksOK,
		ChecksFail:      e.checksFail,
		Dials:           e.dials,
		DialFailure:     e.dialFailure,
	}
	if !e.lastCheck.IsZero() {
		s.LastCheck = e.lastCheck.UTC().Format(time.RFC3339)
	}
	return s
}
