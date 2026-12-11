package upstream

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2" // nosemgrep: go.lang.security.audit.crypto.math_random.math-random-used -- jitter and load balancing, not security
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Options controls upstream selection.
type Options struct {
	Strategy       string
	MaxAttempts    int
	AllowUnhealthy bool
	DialTimeout    time.Duration
	// StickyTTL is how long a client stays on one upstream with the sticky
	// strategy (default 10 minutes).
	StickyTTL time.Duration
	// Routes select an upstream group per connection.
	Routes []Route
	// FallbackGroup is used when a routed group has no usable upstream.
	FallbackGroup string
}

// Route selects an upstream group. Fields within a route are ANDed; values
// within one field are ORed. The first matching route wins.
type Route struct {
	Src     []*net.IPNet
	Dst     []*net.IPNet
	Domains []string
	Ports   []uint16
	DSCP    []uint8
	Group   string
	// Override ignores priority tiers within the matched group.
	Override bool
}

func matchesNet(networks []*net.IPNet, ip net.IP) bool {
	if len(networks) == 0 {
		return true
	}
	if ip == nil {
		return false
	}
	for _, n := range networks {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

func matchesPort(ports []uint16, port uint16) bool {
	if len(ports) == 0 {
		return true
	}
	for _, p := range ports {
		if p == port {
			return true
		}
	}
	return false
}

func matchesDSCP(values []uint8, dscp uint8) bool {
	if len(values) == 0 {
		return true
	}
	for _, v := range values {
		if v == dscp {
			return true
		}
	}
	return false
}

func matchesDomain(domains []string, host string) bool {
	if len(domains) == 0 {
		return true
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	for _, d := range domains {
		d = strings.ToLower(strings.Trim(strings.TrimSpace(d), "."))
		if d == "" {
			continue
		}
		if host == d || strings.HasSuffix(host, "."+d) {
			return true
		}
	}
	return false
}

func (r Route) matches(host string, src, dst net.IP, port uint16, dscp uint8) bool {
	return matchesNet(r.Src, src) &&
		matchesNet(r.Dst, dst) &&
		matchesPort(r.Ports, port) &&
		matchesDSCP(r.DSCP, dscp) &&
		matchesDomain(r.Domains, host)
}

type stickyEntry struct {
	endpoint *Endpoint
	expires  time.Time
}

// Pool selects among a set of upstream endpoints.
type Pool struct {
	endpoints []*Endpoint
	opts      Options
	rr        atomic.Uint64

	mu     sync.Mutex
	sticky map[string]stickyEntry
}

// NewPool creates a pool. The endpoints' health state is shared with the
// caller and updated by health checks.
func NewPool(endpoints []*Endpoint, opts Options) *Pool {
	if opts.MaxAttempts < 1 {
		opts.MaxAttempts = 1
	}
	if opts.StickyTTL <= 0 {
		opts.StickyTTL = 10 * time.Minute
	}
	return &Pool{endpoints: endpoints, opts: opts}
}

// Endpoints returns the configured endpoints.
func (p *Pool) Endpoints() []*Endpoint { return p.endpoints }

// HealthyCount returns the number of endpoints currently considered healthy.
func (p *Pool) HealthyCount() int {
	n := 0
	for _, ep := range p.endpoints {
		if ep.Healthy() {
			n++
		}
	}
	return n
}

// Snapshots returns the state of every endpoint.
func (p *Pool) Snapshots() []Snapshot {
	out := make([]Snapshot, 0, len(p.endpoints))
	for _, ep := range p.endpoints {
		out = append(out, ep.Snapshot())
	}
	return out
}

func (p *Pool) candidates(exclude map[*Endpoint]struct{}, group string, ignorePriority bool) []*Endpoint {
	var healthy, all []*Endpoint
	hasUngrouped := false
	for _, ep := range p.endpoints {
		if _, skip := exclude[ep]; skip {
			continue
		}
		if group != "" && ep.Group != group {
			continue
		}
		if ep.Group == "" {
			hasUngrouped = true
		}
		all = append(all, ep)
		if ep.Healthy() {
			healthy = append(healthy, ep)
		}
	}

	// Ungrouped upstreams are the default pool. Grouped upstreams only serve
	// traffic that a routing rule sends to their group (or everything, when
	// no ungrouped upstream exists at all).
	if group == "" && hasUngrouped {
		healthy = keepUngrouped(healthy)
		all = keepUngrouped(all)
	}

	list := healthy
	if len(list) == 0 {
		if !p.opts.AllowUnhealthy {
			return nil
		}
		list = all
	}
	if len(list) == 0 {
		return nil
	}

	if ignorePriority {
		return list
	}

	// Lower priority values are preferred. Higher priorities only become
	// candidates when no lower-priority endpoint is available, which gives
	// active/standby failover in addition to load balancing.
	minPriority := list[0].Priority
	for _, ep := range list[1:] {
		if ep.Priority < minPriority {
			minPriority = ep.Priority
		}
	}
	// Compact in place instead of allocating a new slice per dial.
	n := 0
	for _, ep := range list {
		if ep.Priority == minPriority {
			list[n] = ep
			n++
		}
	}
	return list[:n]
}

const unknownLatency = 100 * time.Millisecond

// route returns the group selected by the first matching routing rule.
func (p *Pool) route(host string, src, dst net.IP, port uint16, dscp uint8) (string, bool) {
	for _, r := range p.opts.Routes {
		if r.matches(host, src, dst, port, dscp) {
			return r.Group, r.Override
		}
	}
	return "", false
}

func (p *Pool) pick(exclude map[*Endpoint]struct{}, clientKey, group string, ignorePriority bool) *Endpoint {
	list := p.candidates(exclude, group, ignorePriority)
	if len(list) == 0 && group != "" {
		group = p.opts.FallbackGroup
		list = p.candidates(exclude, group, ignorePriority)
		if len(list) == 0 {
			group = ""
			list = p.candidates(exclude, group, ignorePriority)
		}
	}
	if len(list) == 0 {
		return nil
	}

	stickyKey := clientKey
	if stickyKey != "" && group != "" {
		stickyKey += "|" + group
	}

	switch p.opts.Strategy {
	case "round_robin":
		n := p.rr.Add(1) - 1
		return list[int(n%uint64(len(list)))]
	case "least_latency":
		best := list[0]
		bestLat := latencyOr(best)
		for _, ep := range list[1:] {
			if l := latencyOr(ep); l < bestLat {
				best, bestLat = ep, l
			}
		}
		return best
	case "sticky":
		return p.pickSticky(list, stickyKey)
	default: // weighted_random
		return weightedPick(list)
	}
}

func weightedPick(list []*Endpoint) *Endpoint {
	total := 0
	for _, ep := range list {
		total += ep.Weight
	}
	if total <= 0 {
		return list[rand.IntN(len(list))]
	}
	n := rand.IntN(total)
	for _, ep := range list {
		n -= ep.Weight
		if n < 0 {
			return ep
		}
	}
	return list[len(list)-1]
}

func keepUngrouped(list []*Endpoint) []*Endpoint {
	n := 0
	for _, ep := range list {
		if ep.Group == "" {
			list[n] = ep
			n++
		}
	}
	return list[:n]
}

// pickSticky keeps a client on the same upstream for StickyTTL, as long as
// that upstream is still a candidate.
func (p *Pool) pickSticky(list []*Endpoint, key string) *Endpoint {
	if key == "" {
		return weightedPick(list)
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	now := time.Now()
	if e, ok := p.sticky[key]; ok && now.Before(e.expires) {
		for _, ep := range list {
			if ep == e.endpoint {
				return ep
			}
		}
	}

	ep := weightedPick(list)
	if p.sticky == nil {
		p.sticky = make(map[string]stickyEntry)
	}
	p.sticky[key] = stickyEntry{endpoint: ep, expires: now.Add(p.opts.StickyTTL)}
	p.pruneStickyLocked(now)
	return ep
}

func (p *Pool) pruneStickyLocked(now time.Time) {
	const maxEntries = 65536
	if len(p.sticky) <= maxEntries {
		return
	}
	for k, e := range p.sticky {
		if !now.Before(e.expires) {
			delete(p.sticky, k)
		}
	}
	for k := range p.sticky {
		if len(p.sticky) <= maxEntries/2 {
			break
		}
		delete(p.sticky, k)
	}
}

// dialHost picks the name used for the actual connection. SOCKS5 providers
// resolve host themselves; WireGuard is a local interface, so it must use the
// already-known destination IP (never a local DNS lookup of a sniffed name).
func dialHost(ep *Endpoint, host string, originalIP net.IP) string {
	if ep.Kind == KindWireGuard && originalIP != nil {
		return originalIP.String()
	}
	return host
}

func latencyOr(ep *Endpoint) time.Duration {
	if l := ep.Latency(); l > 0 {
		return l
	}
	return unknownLatency
}

// RouteFor returns the routing decision for a connection. It is exported for
// diagnostics and tests.
func (p *Pool) RouteFor(host string, src, dst net.IP, port uint16, dscp uint8) (string, bool) {
	return p.route(host, src, dst, port, dscp)
}

// FallbackGroup returns the configured fallback group.
func (p *Pool) FallbackGroup() string { return p.opts.FallbackGroup }

// RouteGroups returns the configured routing rule groups ("" for a rule
// without a group). Useful for diagnostics.
func (p *Pool) RouteGroups() []string {
	out := make([]string, 0, len(p.opts.Routes))
	for _, r := range p.opts.Routes {
		out = append(out, r.Group)
	}
	return out
}

// WireGuardInterfaces returns the interface names in use, healthy ones
// first and without duplicates.
func (p *Pool) WireGuardInterfaces() []string {
	var healthy, all []string
	seenHealthy := map[string]bool{}
	seenAll := map[string]bool{}
	for _, ep := range p.endpoints {
		if ep.Interface == "" {
			continue
		}
		if !seenAll[ep.Interface] {
			seenAll[ep.Interface] = true
			all = append(all, ep.Interface)
		}
		if ep.Healthy() && !seenHealthy[ep.Interface] {
			seenHealthy[ep.Interface] = true
			healthy = append(healthy, ep.Interface)
		}
	}
	if len(healthy) > 0 {
		return healthy
	}
	return all
}

// UpstreamGroup returns the routing group of the named upstream.
func (p *Pool) UpstreamGroup(name string) string {
	for _, ep := range p.endpoints {
		if ep.Name == name {
			return ep.Group
		}
	}
	return ""
}

// RecordDestination attributes a target host to the named upstream.
func (p *Pool) RecordDestination(upstreamName, host string) {
	for _, ep := range p.endpoints {
		if ep.Name == upstreamName {
			ep.RecordDestination(host)
			return
		}
	}
}

// RecordBytes attributes relayed bytes to the named upstream.
func (p *Pool) RecordBytes(upstreamName string, up, down int64) {
	for _, ep := range p.endpoints {
		if ep.Name == upstreamName {
			ep.RecordBytes(up, down)
			return
		}
	}
}

// DialNamed connects through one specific upstream, bypassing selection.
func (p *Pool) DialNamed(ctx context.Context, name, host string, port uint16) (net.Conn, error) {
	for _, ep := range p.endpoints {
		if ep.Name != name {
			continue
		}
		start := time.Now()
		conn, err := ep.DialContext(ctx, host, port, p.opts.DialTimeout)
		elapsed := time.Since(start)
		if err != nil {
			ep.recordDial(false, err, elapsed)
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		ep.recordDial(true, nil, elapsed)
		return conn, nil
	}
	return nil, fmt.Errorf("upstream %q not found", name)
}

// DialContext connects to host:port through the best available upstream,
// retrying other endpoints on failure. It returns the chosen upstream name.
// originalIP is the destination from the intercepted packet; WireGuard
// endpoints dial it directly instead of resolving host locally.
func (p *Pool) DialContext(ctx context.Context, host string, port uint16, originalIP, clientIP net.IP, dscp uint8) (net.Conn, string, error) {
	if len(p.endpoints) == 0 {
		return nil, "", errors.New("no upstream proxies configured")
	}

	clientKey := ""
	if clientIP != nil {
		clientKey = clientIP.String()
	}
	group, override := p.route(host, clientIP, originalIP, port, dscp)
	tried := make(map[*Endpoint]struct{}, p.opts.MaxAttempts)
	var errs []string
	for range p.opts.MaxAttempts {
		ep := p.pick(tried, clientKey, group, override)
		if ep == nil {
			break
		}
		tried[ep] = struct{}{}

		start := time.Now()
		conn, err := ep.DialContext(ctx, dialHost(ep, host, originalIP), port, p.opts.DialTimeout)
		elapsed := time.Since(start)
		if err == nil {
			ep.recordDial(true, nil, elapsed)
			return conn, ep.Name, nil
		}
		ep.recordDial(false, err, elapsed)
		errs = append(errs, fmt.Sprintf("%s: %v", ep.Name, err))
	}

	if len(errs) == 0 {
		return nil, "", errors.New("no healthy upstream available")
	}
	return nil, "", fmt.Errorf("all upstream attempts failed: %s", strings.Join(errs, "; "))
}
