package wireguard

import (
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/wgctrl"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"

	"socksgate/internal/config"
)

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// TestManagerSetupAndTeardown needs root and a kernel with WireGuard. It
// creates a real interface, configures a peer and a policy route, verifies
// everything and tears it down again.
func TestManagerSetupAndTeardown(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	const (
		iface    = "sgtst0"
		table    = 60123
		priority = 20000
	)

	if link, err := netlink.LinkByName(iface); err == nil {
		netlink.LinkDel(link)
	}

	privateKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peerKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{WireGuard: []config.WireGuardConfig{{
		Interface:  iface,
		PrivateKey: privateKey.String(),
		Address:    []string{"10.99.99.1/32"},
		MTU:        1420,
		Peers: []config.WireGuardPeer{{
			PublicKey:  peerKey.PublicKey().String(),
			Endpoint:   "127.0.0.1:51820",
			AllowedIPs: []string{"0.0.0.0/0"},
		}},
		Route: &config.TunnelRoute{Table: table, RulePriority: priority},
	}}}

	m, err := Setup(cfg, discardLogger())
	if err != nil {
		if errors.Is(err, unix.EOPNOTSUPP) || strings.Contains(err.Error(), "operation not supported") {
			t.Skipf("kernel WireGuard unavailable: %v", err)
		}
		t.Fatal(err)
	}
	defer m.Close()

	link, err := netlink.LinkByName(iface)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := link.(*netlink.Wireguard); !ok {
		t.Fatalf("link type = %T, want *netlink.Wireguard", link)
	}

	addrs, err := netlink.AddrList(link, netlink.FAMILY_V4)
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 || !addrs[0].IP.Equal(net.ParseIP("10.99.99.1")) {
		t.Fatalf("addresses = %v", addrs)
	}

	client, err := wgctrl.New()
	if err != nil {
		t.Fatal(err)
	}
	dev, err := client.Device(iface)
	client.Close()
	if err != nil {
		t.Fatal(err)
	}
	if len(dev.Peers) != 1 || dev.Peers[0].PublicKey != peerKey.PublicKey() {
		t.Fatalf("peers = %+v", dev.Peers)
	}
	if dev.Peers[0].Endpoint == nil || dev.Peers[0].Endpoint.String() != "127.0.0.1:51820" {
		t.Fatalf("endpoint = %v", dev.Peers[0].Endpoint)
	}

	rules, err := netlink.RuleList(netlink.FAMILY_V4)
	if err != nil {
		t.Fatal(err)
	}
	foundRule := false
	for _, r := range rules {
		if r.Table == table && r.Priority == priority && r.OifName == iface {
			foundRule = true
		}
	}
	if !foundRule {
		t.Fatalf("oif rule %d/%d for %s not installed", table, priority, iface)
	}

	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4,
		&netlink.Route{Table: table, LinkIndex: link.Attrs().Index},
		netlink.RT_FILTER_TABLE|netlink.RT_FILTER_OIF)
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 1 || (routes[0].Dst != nil && !routes[0].Dst.IP.Equal(net.IPv4zero)) {
		t.Fatalf("routes = %+v, want one default route", routes)
	}

	m.Close()

	if _, err := netlink.LinkByName(iface); err == nil {
		t.Fatal("interface still exists after Close")
	}
	rules, err = netlink.RuleList(netlink.FAMILY_V4)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rules {
		if r.Table == table && r.Priority == priority && r.OifName == iface {
			t.Fatal("rule still exists after Close")
		}
	}
}

// TestInstallRoute checks the policy route/rule part against a veth
// interface, which does not require WireGuard.
func TestInstallRoute(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	const (
		name     = "sgveth0"
		table    = 60124
		priority = 20001
	)
	link := makeVeth(t, name, "sgveth1")

	if err := installRoute(link, name, config.TunnelRoute{Table: table, RulePriority: priority}); err != nil {
		if errors.Is(err, unix.EOPNOTSUPP) || strings.Contains(err.Error(), "operation not supported") {
			t.Skipf("kernel does not support policy routing: %v", err)
		}
		t.Fatal(err)
	}
	t.Cleanup(func() {
		rules, _ := netlink.RuleList(netlink.FAMILY_V4)
		for i := range rules {
			if rules[i].Table == table && rules[i].Priority == priority {
				netlink.RuleDel(&rules[i])
			}
		}
	})

	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V4,
		&netlink.Route{Table: table, LinkIndex: link.Attrs().Index},
		netlink.RT_FILTER_TABLE|netlink.RT_FILTER_OIF)
	if err != nil {
		t.Fatal(err)
	}
	if len(routes) != 1 || (routes[0].Dst != nil && !routes[0].Dst.IP.Equal(net.IPv4zero)) {
		t.Fatalf("routes = %+v, want one default route", routes)
	}

	rules, err := netlink.RuleList(netlink.FAMILY_V4)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range rules {
		if r.Table == table && r.Priority == priority && r.OifName == name {
			found = true
		}
	}
	if !found {
		t.Fatalf("rule %d/%d for %s not installed", table, priority, name)
	}
}

// TestCloseDoesNotDeleteForeignLink makes sure a manager entry never deletes a
// non-WireGuard interface.
func TestCloseDoesNotDeleteForeignLink(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	const name = "sgveth2"
	makeVeth(t, name, "sgveth3")

	m := &Manager{logger: discardLogger()}
	m.tunnels = map[string]tunnel{name: {name: name}}
	m.Close()

	if _, err := netlink.LinkByName(name); err != nil {
		t.Fatalf("Close deleted a non-wireguard interface: %v", err)
	}
}

func TestAllocateRoutes(t *testing.T) {
	off := false
	wgs := []config.WireGuardConfig{
		{Name: "a", Interface: "wga", Route: &config.TunnelRoute{Table: 60000, RulePriority: 3000}},
		{Name: "b", Interface: "wgb", Route: &config.TunnelRoute{}},
		{Name: "c", Interface: "wgc", Route: &config.TunnelRoute{Enabled: &off}},
		{Name: "d", Interface: "wgd"},
	}
	got := allocateRoutes(wgs)

	if got[0].name != "wga" || got[0].table != 60000 || got[0].priority != 3000 {
		t.Fatalf("explicit route = %+v", got[0])
	}
	if got[1].table == 0 || got[1].table == 60000 || got[1].priority == 3000 {
		t.Fatalf("auto route collided: %+v", got[1])
	}
	if got[2].table != 0 || got[2].priority != 0 {
		t.Fatalf("disabled route was allocated: %+v", got[2])
	}
	if got[3].table == 0 || got[3].table == got[1].table || got[3].priority == got[1].priority {
		t.Fatalf("second auto route collided: %+v", got[3])
	}
}

func makeVeth(t *testing.T, name, peer string) netlink.Link {
	t.Helper()
	if link, err := netlink.LinkByName(name); err == nil {
		netlink.LinkDel(link)
	}
	attrs := netlink.NewLinkAttrs()
	attrs.Name = name
	if err := netlink.LinkAdd(&netlink.Veth{LinkAttrs: attrs, PeerName: peer}); err != nil {
		t.Skipf("veth unavailable: %v", err)
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { netlink.LinkDel(link) })
	if err := netlink.LinkSetUp(link); err != nil {
		t.Fatal(err)
	}
	return link
}

// TestManagerReconcile updates a running tunnel in place and then removes it.
func TestManagerReconcile(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	const iface = "sgtst1"
	if link, err := netlink.LinkByName(iface); err == nil {
		netlink.LinkDel(link)
	}

	privateKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	peerKey, err := wgtypes.GeneratePrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{WireGuard: []config.WireGuardConfig{{
		Interface:  iface,
		PrivateKey: privateKey.String(),
		Address:    []string{"10.99.99.2/32"},
		Peers: []config.WireGuardPeer{{
			PublicKey:  peerKey.PublicKey().String(),
			Endpoint:   "127.0.0.1:51830",
			AllowedIPs: []string{"0.0.0.0/0"},
		}},
	}}}

	m, err := Setup(cfg, discardLogger())
	if err != nil {
		if errors.Is(err, unix.EOPNOTSUPP) || strings.Contains(err.Error(), "operation not supported") {
			t.Skipf("kernel WireGuard unavailable: %v", err)
		}
		t.Fatal(err)
	}
	defer m.Close()

	// Add an address and move the peer endpoint.
	cfg.WireGuard[0].Address = append(cfg.WireGuard[0].Address, "10.99.99.3/32")
	cfg.WireGuard[0].Peers[0].Endpoint = "127.0.0.1:51831"
	if err := m.Reconcile(cfg); err != nil {
		t.Fatal(err)
	}

	link, err := netlink.LinkByName(iface)
	if err != nil {
		t.Fatal(err)
	}
	addrs, err := netlink.AddrList(link, netlink.FAMILY_V4)
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 2 {
		t.Fatalf("addresses = %v, want 2", addrs)
	}
	client, err := wgctrl.New()
	if err != nil {
		t.Fatal(err)
	}
	dev, err := client.Device(iface)
	client.Close()
	if err != nil {
		t.Fatal(err)
	}
	if len(dev.Peers) != 1 || dev.Peers[0].Endpoint.String() != "127.0.0.1:51831" {
		t.Fatalf("peers = %+v", dev.Peers)
	}

	// Remove the extra address again.
	cfg.WireGuard[0].Address = []string{"10.99.99.2/32"}
	if err := m.Reconcile(cfg); err != nil {
		t.Fatal(err)
	}
	addrs, err = netlink.AddrList(link, netlink.FAMILY_V4)
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 {
		t.Fatalf("addresses after removal = %v, want 1", addrs)
	}

	// An empty configuration removes the interface.
	if err := m.Reconcile(&config.Config{}); err != nil {
		t.Fatal(err)
	}
	if _, err := netlink.LinkByName(iface); err == nil {
		t.Fatal("interface still exists after reconcile to empty")
	}
}
