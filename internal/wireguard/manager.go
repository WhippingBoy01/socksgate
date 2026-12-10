// Package wireguard creates and configures WireGuard interfaces from
// socksgate's configuration.
//
// Interfaces listed in the `wireguard` configuration section are owned by
// socksgate: they are created if missing and deleted again on shutdown.
// Interfaces managed by wg-quick or another tool should not be listed there;
// they can still be referenced by an upstream's `interface` field.
package wireguard

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"socksgate/internal/config"
)

type tunnel struct {
	name     string
	table    int
	priority int
}

// Manager owns the configured WireGuard interfaces.
type Manager struct {
	logger  *slog.Logger
	client  *wgctrl.Client
	tunnels []tunnel
}

// Setup creates and configures every WireGuard tunnel in cfg and installs
// their optional policy routes. On error, anything already set up is removed.
func Setup(cfg *config.Config, logger *slog.Logger) (*Manager, error) {
	m := &Manager{logger: logger}
	if len(cfg.WireGuard) == 0 {
		return m, nil
	}

	client, err := wgctrl.New()
	if err != nil {
		return nil, fmt.Errorf("open wireguard control: %w", err)
	}
	m.client = client

	tunnels := allocateRoutes(cfg.WireGuard)

	for i, wg := range cfg.WireGuard {
		t := tunnels[i]
		m.tunnels = append(m.tunnels, t)

		if err := m.setup(wg, t); err != nil {
			m.Close()
			return nil, fmt.Errorf("wireguard %q: %w", t.name, err)
		}
		m.logger.Info("wireguard tunnel configured",
			"interface", t.name,
			"peers", len(wg.Peers),
			"route_table", t.table,
			"rule_priority", t.priority)
	}
	return m, nil
}

func (m *Manager) setup(cfg config.WireGuardConfig, t tunnel) error {
	link, err := ensureLink(t.name)
	if err != nil {
		return err
	}

	for _, addr := range cfg.Address {
		a, err := netlink.ParseAddr(addr)
		if err != nil {
			return fmt.Errorf("address %q: %w", addr, err)
		}
		if err := netlink.AddrReplace(link, a); err != nil {
			// A tunnel may carry an IPv6 address while the kernel was booted
			// with IPv6 disabled. The proxy itself is IPv4-only, so skip it
			// rather than refusing to start.
			if a.IP.To4() == nil && (errors.Is(err, unix.EAFNOSUPPORT) || errors.Is(err, unix.EPROTONOSUPPORT)) {
				m.logger.Warn("skipping IPv6 address: kernel has IPv6 disabled", "interface", t.name, "address", addr)
				continue
			}
			return fmt.Errorf("add address %q: %w", addr, err)
		}
	}

	mtu := cfg.MTU
	if mtu == 0 {
		mtu = config.DefaultWireGuardMTU
	}
	if err := netlink.LinkSetMTU(link, mtu); err != nil {
		return fmt.Errorf("set mtu %d: %w", mtu, err)
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("bring up: %w", err)
	}

	if err := m.configure(cfg); err != nil {
		return err
	}

	if t.table > 0 {
		if err := installRoute(link, t.name, config.TunnelRoute{Table: t.table, RulePriority: t.priority}); err != nil {
			return err
		}
	}
	return nil
}

func ensureLink(name string) (netlink.Link, error) {
	link, err := netlink.LinkByName(name)
	if err == nil {
		if _, ok := link.(*netlink.Wireguard); !ok {
			return nil, fmt.Errorf("interface %q exists but is not a WireGuard interface", name)
		}
		return link, nil
	}

	attrs := netlink.NewLinkAttrs()
	attrs.Name = name
	if err := netlink.LinkAdd(&netlink.Wireguard{LinkAttrs: attrs}); err != nil {
		return nil, fmt.Errorf("create interface %q: %w", name, err)
	}
	link, err = netlink.LinkByName(name)
	if err != nil {
		return nil, fmt.Errorf("look up new interface %q: %w", name, err)
	}
	return link, nil
}

func (m *Manager) configure(cfg config.WireGuardConfig) error {
	privateKey, err := wgtypes.ParseKey(cfg.PrivateKey)
	if err != nil {
		return fmt.Errorf("private key: %w", err)
	}

	deviceCfg := wgtypes.Config{
		PrivateKey:   &privateKey,
		ReplacePeers: true,
	}
	if cfg.ListenPort > 0 {
		port := cfg.ListenPort
		deviceCfg.ListenPort = &port
	}

	for i, peer := range cfg.Peers {
		publicKey, err := wgtypes.ParseKey(peer.PublicKey)
		if err != nil {
			return fmt.Errorf("peers[%d].public_key: %w", i, err)
		}
		peerCfg := wgtypes.PeerConfig{
			PublicKey:         publicKey,
			ReplaceAllowedIPs: true,
		}
		if peer.PresharedKey != "" {
			psk, err := wgtypes.ParseKey(peer.PresharedKey)
			if err != nil {
				return fmt.Errorf("peers[%d].preshared_key: %w", i, err)
			}
			peerCfg.PresharedKey = &psk
		}
		if peer.Endpoint != "" {
			ep, err := net.ResolveUDPAddr("udp", peer.Endpoint)
			if err != nil {
				return fmt.Errorf("peers[%d].endpoint %q: %w", i, peer.Endpoint, err)
			}
			peerCfg.Endpoint = ep
		}
		allowed := peer.AllowedIPs
		if len(allowed) == 0 {
			allowed = []string{"0.0.0.0/0", "::/0"}
		}
		for _, cidr := range allowed {
			_, network, err := net.ParseCIDR(cidr)
			if err != nil {
				return fmt.Errorf("peers[%d].allowed_ips %q: %w", i, cidr, err)
			}
			peerCfg.AllowedIPs = append(peerCfg.AllowedIPs, *network)
		}
		if keepalive := peer.Keepalive(); keepalive > 0 {
			interval := time.Duration(keepalive) * time.Second
			peerCfg.PersistentKeepaliveInterval = &interval
		}
		deviceCfg.Peers = append(deviceCfg.Peers, peerCfg)
	}

	if err := m.client.ConfigureDevice(cfg.Interface, deviceCfg); err != nil {
		return fmt.Errorf("configure device: %w", err)
	}
	return nil
}

// installRoute adds a default route in a dedicated table and an oif rule so
// only sockets bound to the interface use it.
func installRoute(link netlink.Link, name string, r config.TunnelRoute) error {
	route := &netlink.Route{
		LinkIndex: link.Attrs().Index,
		Table:     r.Table,
		Scope:     netlink.SCOPE_LINK,
		// An explicit 0.0.0.0/0 keeps netlink happy; the kernel stores it as
		// the default route.
		Dst: &net.IPNet{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
	}
	if err := netlink.RouteReplace(route); err != nil {
		return fmt.Errorf("install route table %d: %w", r.Table, err)
	}
	// Some kernels silently ignore the table and put the route in main.
	// Never leave a default route behind in that case.
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4,
		&netlink.Route{Table: r.Table, LinkIndex: link.Attrs().Index},
		netlink.RT_FILTER_TABLE|netlink.RT_FILTER_OIF)
	if err != nil || len(routes) == 0 {
		_ = netlink.RouteDel(route)
		if err == nil {
			err = unix.EOPNOTSUPP
		}
		return fmt.Errorf("verify route in table %d: %w", r.Table, err)
	}

	rule := netlink.NewRule()
	rule.Family = netlink.FAMILY_V4
	rule.Table = r.Table
	rule.Priority = r.RulePriority
	rule.OifName = name
	if err := netlink.RuleAdd(rule); err != nil && !errors.Is(err, unix.EEXIST) {
		_ = netlink.RouteDel(route)
		return fmt.Errorf("install oif rule priority %d: %w", r.RulePriority, err)
	}
	return nil
}

// allocateRoutes assigns interface names and policy-route tables/priorities.
// Explicit values are reserved first; automatic ones start at the wg-quick
// defaults (table 51820, priority 1000).
func allocateRoutes(wgs []config.WireGuardConfig) []tunnel {
	tunnels := make([]tunnel, len(wgs))
	usedTables := map[int]bool{}
	usedPriorities := map[int]bool{}

	for i, wg := range wgs {
		name := wg.Interface
		if name == "" {
			name = wg.Name
		}
		tunnels[i].name = name
		if wg.Route != nil && wg.Route.IsEnabled() {
			if wg.Route.Table != 0 {
				usedTables[wg.Route.Table] = true
			}
			if wg.Route.RulePriority != 0 {
				usedPriorities[wg.Route.RulePriority] = true
			}
		}
	}

	nextTable, nextPriority := 51820, 1000
	allocate := func(used map[int]bool, next *int) int {
		for used[*next] {
			*next++
		}
		v := *next
		used[v] = true
		*next++
		return v
	}

	for i, wg := range wgs {
		if wg.Route != nil && !wg.Route.IsEnabled() {
			continue
		}
		table, priority := 0, 0
		if wg.Route != nil {
			table, priority = wg.Route.Table, wg.Route.RulePriority
		}
		if table == 0 {
			table = allocate(usedTables, &nextTable)
		}
		if priority == 0 {
			priority = allocate(usedPriorities, &nextPriority)
		}
		tunnels[i].table, tunnels[i].priority = table, priority
	}
	return tunnels
}

// Close removes the configured rules and interfaces.
func (m *Manager) Close() {
	for i := len(m.tunnels) - 1; i >= 0; i-- {
		t := m.tunnels[i]
		if t.table > 0 {
			rules, err := netlink.RuleList(netlink.FAMILY_V4)
			if err == nil {
				for j := range rules {
					rule := &rules[j]
					if rule.Table == t.table && rule.Priority == t.priority && rule.OifName == t.name {
						if err := netlink.RuleDel(rule); err != nil {
							m.logger.Debug("remove wireguard rule", "interface", t.name, "error", err)
						}
					}
				}
			}
		}

		link, err := netlink.LinkByName(t.name)
		if err != nil {
			continue
		}
		// Never delete an interface we did not create as WireGuard, even if
		// the configuration listed it.
		if _, ok := link.(*netlink.Wireguard); !ok {
			m.logger.Warn("refusing to delete non-wireguard interface", "interface", t.name)
			continue
		}
		if err := netlink.LinkDel(link); err != nil {
			m.logger.Warn("remove wireguard interface", "interface", t.name, "error", err)
		} else {
			m.logger.Info("wireguard tunnel removed", "interface", t.name)
		}
	}
	m.tunnels = nil
	if m.client != nil {
		m.client.Close()
		m.client = nil
	}
}
