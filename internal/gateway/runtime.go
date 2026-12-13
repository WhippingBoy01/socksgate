package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"socksgate/internal/admin"
	"socksgate/internal/config"
	"socksgate/internal/icmprelay"
	"socksgate/internal/redirect"
	"socksgate/internal/resources"
	"socksgate/internal/sniff"
	"socksgate/internal/socks"
	"socksgate/internal/upstream"
)

// SecretPlaceholder replaces passwords in API responses. When a submitted
// configuration still contains it, the running secret is restored.
const SecretPlaceholder = config.SecretPlaceholder // #nosec G101 -- redaction marker, not a credential

// WireGuardManager applies tunnel configuration to a running system.
type WireGuardManager interface {
	Reconcile(cfg *config.Config) error
}

// Options configures a Runtime.
type Options struct {
	ConfigPath    string
	Config        *config.Config
	Logger        *slog.Logger
	Metrics       *socks.Metrics
	Redirector    *redirect.Redirector
	Interface     string
	InterceptAddr string
	LocalIPs      []net.IP
	Resources     resources.Info
	Version       string
	Started       time.Time
	LogLevel      *slog.LevelVar
	Live          *socks.LiveConfig
	AdminSettings *admin.Settings
	WireGuard     WireGuardManager
	// AdminListen is the configured admin address, used to refuse removing
	// the token on a network-exposed listener.
	AdminListen string
}

// Runtime owns the live upstream pool and applies configuration updates.
type Runtime struct {
	mu sync.Mutex

	baseCtx context.Context
	cfgPath string
	cfg     *config.Config
	logger  *slog.Logger
	metrics *socks.Metrics

	redirector    *redirect.Redirector
	switcher      *upstream.Switcher
	pool          *upstream.Pool
	healthCancel  context.CancelFunc
	sampler       *resources.Sampler
	logLevel      *slog.LevelVar
	live          *socks.LiveConfig
	adminSettings *admin.Settings
	wireGuard     WireGuardManager
	adminListen   string
	relay         *icmprelay.Relay
	relayCancel   context.CancelFunc
	relayDone     chan struct{}
	started       time.Time
	version       string
	iface         string
	interceptAddr string
	localIPs      []net.IP
}

// New builds the initial upstream pool, checks it for loops and starts its
// health checks.
func New(ctx context.Context, opts Options) (*Runtime, error) {
	spec, err := listenerSpecFor(opts.InterceptAddr)
	if err != nil {
		return nil, err
	}
	pool, err := buildPool(ctx, opts.Config, []listenerSpec{spec}, opts.LocalIPs, opts.Logger)
	if err != nil {
		return nil, err
	}
	healthCtx, cancel := context.WithCancel(ctx)
	pool.StartHealthChecks(healthCtx, opts.Logger)

	rt := &Runtime{
		baseCtx:       ctx,
		cfgPath:       opts.ConfigPath,
		cfg:           opts.Config,
		logger:        opts.Logger,
		metrics:       opts.Metrics,
		redirector:    opts.Redirector,
		switcher:      upstream.NewSwitcher(pool),
		pool:          pool,
		healthCancel:  cancel,
		sampler:       resources.NewSampler(opts.Resources),
		logLevel:      opts.LogLevel,
		live:          opts.Live,
		adminSettings: opts.AdminSettings,
		wireGuard:     opts.WireGuard,
		adminListen:   opts.AdminListen,
		started:       opts.Started,
		version:       opts.Version,
		iface:         opts.Interface,
		interceptAddr: opts.InterceptAddr,
		localIPs:      opts.LocalIPs,
	}

	if opts.Config.ICMPModeValue() == "tunnel" {
		if err := rt.startRelay(); err != nil {
			cancel()
			return nil, err
		}
	}
	return rt, nil
}

func (r *Runtime) startRelay() error {
	if r.redirector == nil {
		return fmt.Errorf("ICMP relay requires the eBPF datapath")
	}
	relay, err := icmprelay.New(r.logger, r.switcher.WireGuardInterfaces)
	if err != nil {
		return fmt.Errorf("start ICMP relay: %w", err)
	}
	ctx, cancel := context.WithCancel(r.baseCtx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		relay.Run(ctx, r.redirector.ICMPPackets())
	}()
	r.relay, r.relayCancel, r.relayDone = relay, cancel, done
	return nil
}

func (r *Runtime) stopRelay() {
	if r.relayCancel != nil {
		r.relayCancel()
		<-r.relayDone
		r.relayCancel, r.relayDone = nil, nil
	}
	if r.relay != nil {
		r.relay.Close()
		r.relay = nil
	}
}

// Close stops the ICMP relay.
func (r *Runtime) Close() {
	r.stopRelay()
}

// Switcher returns the dialer used by the proxy listener.
func (r *Runtime) Switcher() *upstream.Switcher { return r.switcher }

// Pool returns the current upstream pool.
func (r *Runtime) Pool() *upstream.Pool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.pool
}

// TestUpstream opens and closes one connection through the named upstream.
// The fixed target keeps this from becoming a general-purpose connect API.
func (r *Runtime) TestUpstream(name string) error {
	ctx, cancel := context.WithTimeout(r.baseCtx, 15*time.Second)
	defer cancel()
	conn, err := r.switcher.DialNamed(ctx, name, "9.9.9.9", 443)
	if err != nil {
		return err
	}
	return conn.Close()
}

// Ready reports whether at least one upstream is currently usable.
func (r *Runtime) Ready() bool {
	return r.Pool().HealthyCount() > 0
}

// Upstreams returns the current upstream snapshots.
func (r *Runtime) Upstreams() []upstream.Snapshot {
	return r.Pool().Snapshots()
}

// UDPEvents returns recent sampled UDP events.
func (r *Runtime) PacketEvents(limit int) []redirect.PacketEvent {
	return r.redirector.PacketEvents(limit)
}

// Flows returns the active redirect flows matching filter.
func (r *Runtime) Flows(limit int, filter redirect.FlowFilter) ([]redirect.Flow, bool, error) {
	return r.redirector.Flows(limit, filter)
}

// Status returns the complete runtime status.
func (r *Runtime) Status() admin.Status {
	r.mu.Lock()
	pool := r.pool
	strategy := r.cfg.Balancing.Strategy
	r.mu.Unlock()

	st := admin.Status{
		Version:       r.version,
		UptimeSeconds: time.Since(r.started).Seconds(),
		Strategy:      strategy,
		RouteGroups:   pool.RouteGroups(),
		Interface:     r.iface,
		InterceptAddr: r.interceptAddr,
		Upstreams:     pool.Snapshots(),
		Socks:         r.metrics.Snapshot(),
	}
	u := r.sampler.Sample()
	cores := make([]admin.CoreStats, 0, len(u.Cores))
	for _, c := range u.Cores {
		cores = append(cores, admin.CoreStats{CPU: c.CPU, Percent: c.Percent})
	}
	st.Process = admin.ProcessStats{
		CPUs:             u.CPUs,
		Cores:            cores,
		CPUPercent:       u.CPUPercent,
		RSSBytes:         u.RSSBytes,
		MemoryLimitBytes: u.MemoryLimitBytes,
		GoHeapBytes:      u.GoHeapBytes,
		Threads:          u.Threads,
		Goroutines:       u.Goroutines,
		Load1:            u.Load1,
		Load5:            u.Load5,
		Load15:           u.Load15,
	}
	if r.redirector != nil {
		if counters, err := r.redirector.Stats(); err == nil {
			st.EBPF = &admin.EBPFStats{
				IngressPackets:    counters.IngressPackets,
				RedirectedPackets: counters.RedirectedPackets,
				EgressPackets:     counters.EgressPackets,
				NewFlows:          counters.NewFlows,
				UDPDropped:        counters.UDPDropped,
				UDPPassedBytes:    counters.UDPPassedBytes,
				UDPDroppedBytes:   counters.UDPDroppedBytes,
				IPv6Bytes:         counters.IPv6Bytes,
				OtherBytes:        counters.OtherBytes,
				ICMPBytes:         counters.ICMPBytes,
				ICMPTunneled:      counters.ICMPTunneled,
				ICMPDropped:       counters.ICMPDropped,
			}
		}
	}
	return st
}

// ConfigDocument returns the current configuration as YAML with secrets
// redacted, plus a revision identifying that exact document.
func (r *Runtime) ConfigDocument() (admin.ConfigDocument, error) {
	r.mu.Lock()
	cfg := r.cfg
	r.mu.Unlock()

	doc, err := configDocument(cfg)
	if err != nil {
		return admin.ConfigDocument{}, err
	}
	doc.Path = r.cfgPath
	return doc, nil
}

func configDocument(cfg *config.Config) (admin.ConfigDocument, error) {
	data, err := yaml.Marshal(redactConfig(cfg))
	if err != nil {
		return admin.ConfigDocument{}, err
	}
	sum := sha256.Sum256(data)
	return admin.ConfigDocument{YAML: string(data), Revision: hex.EncodeToString(sum[:8])}, nil
}

// ValidateConfig parses and validates a configuration document.
func (r *Runtime) ValidateConfig(data []byte) error {
	_, err := config.Load(data)
	return err
}

// UpdateConfig validates data, restores redacted secrets, optionally writes it
// to disk, then hot-applies the upstream-related sections.
func (r *Runtime) UpdateConfig(data []byte, persist bool, revision string) (admin.UpdateResult, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if revision != "" {
		current, err := configDocument(r.cfg)
		if err != nil {
			return admin.UpdateResult{}, err
		}
		if revision != current.Revision {
			return admin.UpdateResult{}, admin.ErrConfigConflict
		}
	}

	newCfg, err := config.Load(data)
	if err != nil {
		return admin.UpdateResult{}, err
	}
	newCfg, err = mergeSecrets(newCfg, r.cfg)
	if err != nil {
		return admin.UpdateResult{}, err
	}

	restart := restartRequiredFields(r.cfg, newCfg)
	if restart == nil {
		restart = []string{}
	}
	relevant := changedUpstreamSections(r.cfg, newCfg)

	var newPool *upstream.Pool
	if len(relevant) > 0 {
		spec, err := listenerSpecFor(r.interceptAddr)
		if err != nil {
			return admin.UpdateResult{}, err
		}
		newPool, err = buildPool(r.baseCtx, newCfg, []listenerSpec{spec}, r.localIPs, r.logger)
		if err != nil {
			return admin.UpdateResult{}, err
		}
	}

	if persist {
		if err := saveConfig(r.cfgPath, newCfg); err != nil {
			return admin.UpdateResult{}, err
		}
	}

	applied := []string{}
	if (!sameSlice(r.cfg.UDPMode.Ports, newCfg.UDPMode.Ports) || r.cfg.UDPMode.All != newCfg.UDPMode.All) && r.redirector != nil {
		if err := r.redirector.UpdateUDPBlock(newCfg.UDPMode.Ports, newCfg.UDPMode.All); err != nil {
			return admin.UpdateResult{}, fmt.Errorf("update block_udp_ports: %w", err)
		}
		applied = append(applied, "block_udp_ports")
	}
	if !reflect.DeepEqual(r.cfg.Sniff, newCfg.Sniff) {
		if r.live != nil {
			var opts *sniff.Options
			if newCfg.Sniff.Enabled {
				opts = &sniff.Options{Timeout: newCfg.Sniff.Timeout.Std(), MaxBytes: newCfg.Sniff.MaxBytes}
			}
			r.live.SetSniff(opts)
		}
		applied = append(applied, "sniff")
	}
	if r.cfg.Relay.IdleTimeout != newCfg.Relay.IdleTimeout {
		if r.live != nil {
			r.live.SetIdleTimeout(newCfg.Relay.IdleTimeout.Std())
		}
		applied = append(applied, "relay.idle_timeout")
	}
	if newCfg.Admin.Token == "" && r.cfg.Admin.Token != "" && !loopbackAddr(r.adminListen) {
		return admin.UpdateResult{}, fmt.Errorf("refusing to remove admin.token while the API listens on %s", r.adminListen)
	}
	if r.cfg.Admin.Token != newCfg.Admin.Token ||
		r.cfg.Admin.ReadonlyToken != newCfg.Admin.ReadonlyToken ||
		r.cfg.Admin.GUIEnabled() != newCfg.Admin.GUIEnabled() {
		if r.adminSettings != nil {
			r.adminSettings.Set(newCfg.Admin.Token, newCfg.Admin.ReadonlyToken, newCfg.Admin.GUIEnabled())
		}
		applied = append(applied, "admin.auth")
	}
	if !sameSlice(r.cfg.WireGuard, newCfg.WireGuard) {
		if r.wireGuard != nil {
			if err := r.wireGuard.Reconcile(newCfg); err != nil {
				return admin.UpdateResult{}, fmt.Errorf("update wireguard: %w", err)
			}
			// New tunnel addresses are local and must never be intercepted.
			if r.redirector != nil {
				ips, err := LocalIPv4s()
				if err != nil {
					return admin.UpdateResult{}, fmt.Errorf("list local addresses: %w", err)
				}
				if err := r.redirector.UpdateLocalIPs(ips); err != nil {
					return admin.UpdateResult{}, fmt.Errorf("update local addresses: %w", err)
				}
			}
		}
		applied = append(applied, "wireguard")
	}
	if r.cfg.ICMPModeValue() != newCfg.ICMPModeValue() {
		mode := newCfg.ICMPModeValue()
		if mode == "tunnel" {
			if err := r.startRelay(); err != nil {
				return admin.UpdateResult{}, err
			}
		}
		if r.redirector != nil {
			if err := r.redirector.SetICMPMode(mode); err != nil {
				if mode == "tunnel" {
					r.stopRelay()
				}
				return admin.UpdateResult{}, fmt.Errorf("update icmp_mode: %w", err)
			}
		}
		if mode != "tunnel" {
			r.stopRelay()
		}
		applied = append(applied, "icmp_mode")
	}
	if r.cfg.LogLevel != newCfg.LogLevel {
		if r.logLevel != nil {
			r.logLevel.Set(newCfg.SlogLevel())
		}
		applied = append(applied, "log_level")
	}
	if newPool != nil {
		healthCtx, cancel := context.WithCancel(r.baseCtx)
		newPool.StartHealthChecks(healthCtx, r.logger)
		oldCancel := r.healthCancel
		r.healthCancel = cancel
		r.pool = newPool
		r.switcher.Swap(newPool)
		if oldCancel != nil {
			oldCancel()
		}
		applied = append(applied, relevant...)
	}
	r.cfg = newCfg

	result := admin.UpdateResult{Saved: persist, Applied: applied, RestartRequired: restart}
	if doc, err := configDocument(newCfg); err == nil {
		result.Revision = doc.Revision
	}
	return result, nil
}

func buildPool(ctx context.Context, cfg *config.Config, listeners []listenerSpec, localIPs []net.IP, logger *slog.Logger) (*upstream.Pool, error) {
	peerEndpoint := make(map[string]string, len(cfg.WireGuard))
	for _, tunnel := range cfg.WireGuard {
		if len(tunnel.Peers) > 0 {
			peerEndpoint[tunnel.Interface] = tunnel.Peers[0].Endpoint
		}
	}

	endpoints := make([]*upstream.Endpoint, 0, len(cfg.Upstreams))
	for _, u := range cfg.Upstreams {
		h := cfg.HealthFor(u)
		opts := upstream.HealthOptions{
			Enabled:          h.Enabled == nil || *h.Enabled,
			Interval:         h.Interval.Std(),
			Timeout:          h.Timeout.Std(),
			Probe:            h.Probe,
			Target:           h.Target,
			FailThreshold:    h.FailThreshold,
			SuccessThreshold: h.SuccessThreshold,
		}
		var ep *upstream.Endpoint
		var err error
		if u.Kind() == "wireguard" {
			iface := u.WireGuardInterface()
			ep = upstream.NewInterfaceEndpoint(u.Name, iface, u.Weight, opts)
			ep.PeerEndpoint = peerEndpoint[iface]
			if _, err := net.InterfaceByName(iface); err != nil {
				logger.Warn("wireguard interface not found; connections will fail until it exists",
					"interface", iface, "error", err)
			}
		} else {
			ep, err = upstream.NewEndpoint(u.Name, u.URL, u.Weight, opts)
			if err != nil {
				return nil, err
			}
			// Optionally bind the connection to the SOCKS5 provider to an
			// interface (e.g. a WireGuard tunnel).
			ep.Interface = u.Interface
		}
		ep.Priority = u.Priority
		ep.Group = u.Group
		endpoints = append(endpoints, ep)
	}

	if err := resolveAndGuardUpstreams(ctx, endpoints, listeners, localIPs, logger); err != nil {
		return nil, err
	}

	routes := make([]upstream.Route, 0, len(cfg.Routing))
	for i, rc := range cfg.Routing {
		route := upstream.Route{
			Group:    rc.Group,
			Domains:  rc.Domains,
			Ports:    rc.Ports,
			DSCP:     rc.DSCP,
			Override: rc.Override,
		}
		for _, v := range rc.Src {
			n, err := config.ParseIPv4CIDR(v)
			if err != nil {
				return nil, fmt.Errorf("routing[%d].src: %w", i, err)
			}
			route.Src = append(route.Src, n)
		}
		for _, v := range rc.Dst {
			n, err := config.ParseIPv4CIDR(v)
			if err != nil {
				return nil, fmt.Errorf("routing[%d].dst: %w", i, err)
			}
			route.Dst = append(route.Dst, n)
		}
		routes = append(routes, route)
	}

	return upstream.NewPool(endpoints, upstream.Options{
		Strategy:       cfg.Balancing.Strategy,
		MaxAttempts:    cfg.Balancing.MaxAttempts,
		AllowUnhealthy: cfg.Balancing.AllowUnhealthy,
		DialTimeout:    cfg.Relay.DialTimeout.Std(),
		StickyTTL:      cfg.Balancing.StickyTTL.Std(),
		Routes:         routes,
		FallbackGroup:  cfg.RoutingFallbackGroup,
	}), nil
}

// sameSlice treats nil and empty slices as equal (a YAML round trip can turn
// one into the other).
// loopbackAddr reports whether an admin listen address is local-only.
func loopbackAddr(addr string) bool {
	if addr == "" {
		return true
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func sameSlice[T any](a, b []T) bool {
	if len(a) == 0 && len(b) == 0 {
		return true
	}
	return reflect.DeepEqual(a, b)
}

func changedUpstreamSections(old, new *config.Config) []string {
	var out []string
	if !reflect.DeepEqual(old.Upstreams, new.Upstreams) {
		out = append(out, "upstreams")
	}
	if old.Balancing != new.Balancing {
		out = append(out, "selection")
	}
	if !reflect.DeepEqual(old.Health, new.Health) {
		out = append(out, "health")
	}
	if old.Relay.DialTimeout != new.Relay.DialTimeout {
		out = append(out, "relay.dial_timeout")
	}
	if !sameSlice(old.Routing, new.Routing) || old.RoutingFallbackGroup != new.RoutingFallbackGroup {
		out = append(out, "routing")
	}
	return out
}

func restartRequiredFields(old, new *config.Config) []string {
	var out []string
	if old.Admin.Listen != new.Admin.Listen ||
		old.Admin.TLSCert != new.Admin.TLSCert ||
		old.Admin.TLSKey != new.Admin.TLSKey ||
		!reflect.DeepEqual(old.Admin.TLS, new.Admin.TLS) {
		out = append(out, "admin.listen")
	}
	return out
}

func redactConfig(cfg *config.Config) *config.Config {
	out := *cfg
	out.Upstreams = append([]config.UpstreamConfig(nil), cfg.Upstreams...)
	for i := range out.Upstreams {
		out.Upstreams[i].URL = redactURL(out.Upstreams[i].URL)
	}
	if out.Admin.Token != "" {
		out.Admin.Token = SecretPlaceholder
	}
	if out.Admin.ReadonlyToken != "" {
		out.Admin.ReadonlyToken = SecretPlaceholder
	}
	out.WireGuard = append([]config.WireGuardConfig(nil), cfg.WireGuard...)
	for i := range out.WireGuard {
		wg := &out.WireGuard[i]
		if wg.PrivateKey != "" {
			wg.PrivateKey = SecretPlaceholder
		}
		wg.Peers = append([]config.WireGuardPeer(nil), wg.Peers...)
		for j := range wg.Peers {
			if wg.Peers[j].PresharedKey != "" {
				wg.Peers[j].PresharedKey = SecretPlaceholder
			}
		}
	}
	return &out
}

func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return raw
	}
	if _, hasPassword := u.User.Password(); !hasPassword {
		return raw
	}
	u.User = url.UserPassword(u.User.Username(), SecretPlaceholder)
	return u.String()
}

func mergeSecrets(newCfg, oldCfg *config.Config) (*config.Config, error) {
	if newCfg.Admin.Token == SecretPlaceholder {
		newCfg.Admin.Token = oldCfg.Admin.Token
	}
	if newCfg.Admin.ReadonlyToken == SecretPlaceholder {
		newCfg.Admin.ReadonlyToken = oldCfg.Admin.ReadonlyToken
	}

	oldTunnels := make(map[string]config.WireGuardConfig, len(oldCfg.WireGuard))
	for _, wg := range oldCfg.WireGuard {
		oldTunnels[wg.Interface] = wg
	}
	for i := range newCfg.WireGuard {
		wg := &newCfg.WireGuard[i]
		if wg.PrivateKey == SecretPlaceholder {
			old, ok := oldTunnels[wg.Interface]
			if !ok {
				return nil, fmt.Errorf("wireguard %q contains the secret placeholder but does not exist in the running configuration", wg.Interface)
			}
			wg.PrivateKey = old.PrivateKey
		}
		for j := range wg.Peers {
			peer := &wg.Peers[j]
			if peer.PresharedKey != SecretPlaceholder {
				continue
			}
			restored := ""
			if old, ok := oldTunnels[wg.Interface]; ok {
				for _, oldPeer := range old.Peers {
					if oldPeer.PublicKey == peer.PublicKey {
						restored = oldPeer.PresharedKey
						break
					}
				}
			}
			if restored == "" {
				return nil, fmt.Errorf("wireguard %q peer %q: cannot restore preshared key", wg.Interface, peer.PublicKey)
			}
			peer.PresharedKey = restored
		}
	}

	oldURLs := make(map[string]string, len(oldCfg.Upstreams))
	for _, u := range oldCfg.Upstreams {
		oldURLs[u.Name] = u.URL
	}
	for i := range newCfg.Upstreams {
		u := &newCfg.Upstreams[i]
		parsed, err := url.Parse(u.URL)
		if err != nil || parsed.User == nil {
			continue
		}
		pass, hasPassword := parsed.User.Password()
		if !hasPassword || pass != SecretPlaceholder {
			continue
		}
		oldURL, ok := oldURLs[u.Name]
		if !ok {
			return nil, fmt.Errorf("upstream %q contains the secret placeholder but does not exist in the running configuration", u.Name)
		}
		oldParsed, err := url.Parse(oldURL)
		if err != nil || oldParsed.User == nil {
			return nil, fmt.Errorf("cannot restore the secret for upstream %q", u.Name)
		}
		oldPass, _ := oldParsed.User.Password()
		parsed.User = url.UserPassword(parsed.User.Username(), oldPass)
		u.URL = parsed.String()
	}
	return newCfg, nil
}

func saveConfig(path string, cfg *config.Config) error {
	// Keep the file as it was before the first API save, so a mistaken save
	// can always be undone.
	backup := path + ".orig"
	if _, err := os.Stat(backup); errors.Is(err, os.ErrNotExist) {
		// path is the operator-supplied configuration path, not untrusted input.
		if data, err := os.ReadFile(path); err == nil { // #nosec G304 -- operator-supplied config path
			if err := os.WriteFile(backup, data, 0o600); err != nil { // #nosec G703 -- fixed suffix on the config path
				return fmt.Errorf("write config backup: %w", err)
			}
		}
	}

	data, err := yaml.Marshal(cfg)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".socksgate-*.yaml")
	if err != nil {
		return fmt.Errorf("create temporary config: %w", err)
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return fmt.Errorf("replace config: %w", err)
	}
	return nil
}
