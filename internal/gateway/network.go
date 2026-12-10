// Package gateway wires the runtime state: upstream pool, configuration and
// hot reload support.
package gateway

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"socksgate/internal/upstream"
)

// DetectInterface picks the Ethernet interface carrying the default route,
// falling back to the first non-loopback interface with an IPv4 address and a
// hardware address (WireGuard/tun interfaces have none).
func DetectInterface() (*net.Interface, error) {
	if name := defaultRouteInterface(); name != "" {
		if iface, err := net.InterfaceByName(name); err == nil {
			if iface.Flags&net.FlagUp != 0 && FirstIPv4(iface) != nil && len(iface.HardwareAddr) > 0 {
				return iface, nil
			}
		}
	}

	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for i := range ifaces {
		iface := &ifaces[i]
		if iface.Flags&net.FlagLoopback != 0 || iface.Flags&net.FlagUp == 0 {
			continue
		}
		if len(iface.HardwareAddr) == 0 || FirstIPv4(iface) == nil {
			continue
		}
		return iface, nil
	}
	return nil, fmt.Errorf("no ethernet interface with an IPv4 address found")
}

// defaultRouteInterface parses /proc/net/route for the IPv4 default route.
func defaultRouteInterface() string {
	data, err := os.ReadFile("/proc/net/route")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 8 {
			continue
		}
		if f[1] == "00000000" && f[7] == "00000000" && f[0] != "lo" {
			return f[0]
		}
	}
	return ""
}

// LocalIPv4s returns every IPv4 address configured on the host.
func LocalIPv4s() ([]net.IP, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []net.IP
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var ip net.IP
			switch v := a.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if v4 := ip.To4(); v4 != nil {
				out = append(out, v4)
			}
		}
	}
	return out, nil
}

// FirstIPv4 returns the first IPv4 address of an interface.
func FirstIPv4(iface *net.Interface) net.IP {
	addrs, err := iface.Addrs()
	if err != nil {
		return nil
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			if v4 := n.IP.To4(); v4 != nil {
				return v4
			}
		}
	}
	return nil
}

func containsIP(ips []net.IP, want net.IP) bool {
	for _, ip := range ips {
		if ip.Equal(want) {
			return true
		}
	}
	return false
}

// listenerSpec describes the local TCP listener for the loop guard.
type listenerSpec struct {
	ip   net.IP
	port int
}

func listenerSpecFor(addr string) (listenerSpec, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return listenerSpec{}, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return listenerSpec{}, err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return listenerSpec{}, fmt.Errorf("listener host %q is not an IP address", host)
	}
	return listenerSpec{ip: ip, port: port}, nil
}

// resolveAndGuardUpstreams resolves SOCKS5 upstream host names with the local
// resolver exactly once, rejects addresses that point back at socksgate's own
// listener, and pins the result. Pinning guarantees that the upstream's own
// address is never looked up through the SOCKS chain later on.
func resolveAndGuardUpstreams(ctx context.Context, endpoints []*upstream.Endpoint, listeners []listenerSpec, localIPs []net.IP, logger *slog.Logger) error {
	for _, ep := range endpoints {
		if ep.Kind != upstream.KindSOCKS5 || ep.Server == "" {
			continue
		}
		host, portStr, err := net.SplitHostPort(ep.Server)
		if err != nil {
			continue
		}
		port, err := strconv.Atoi(portStr)
		if err != nil {
			continue
		}

		ips, err := resolveHost(ctx, host)
		if err != nil || len(ips) == 0 {
			if err == nil {
				err = fmt.Errorf("no addresses returned")
			}
			return fmt.Errorf("resolve upstream %q (%s) at startup: %w", ep.Name, host, err)
		}

		for _, ip := range ips {
			if !containsIP(localIPs, ip) && !ip.IsLoopback() {
				continue
			}
			for _, l := range listeners {
				if l.port == port && l.ip.Equal(ip) {
					return fmt.Errorf("upstream %q (%s) points at socksgate's own listener on %s:%d", ep.Name, ep.Server, ip, port)
				}
			}
		}

		if net.ParseIP(host) != nil {
			continue
		}
		addrs := pinAddresses(ips, portStr)
		ep.PinAddresses(addrs)
		logger.Info("upstream hostname resolved locally and pinned",
			"upstream", ep.Name, "hostname", host, "addresses", addrs)
	}
	return nil
}

// pinAddresses orders IPv4 before IPv6 and removes duplicates. IPv4 is the
// common working path, so an unreachable IPv6 address cannot eat the timeout.
func pinAddresses(ips []net.IP, port string) []string {
	var v4, v6 []string
	seen := make(map[string]bool, len(ips))
	add := func(dst *[]string, ip net.IP) {
		addr := net.JoinHostPort(ip.String(), port)
		if seen[addr] {
			return
		}
		seen[addr] = true
		*dst = append(*dst, addr)
	}
	for _, ip := range ips {
		if ip.To4() != nil {
			add(&v4, ip)
		} else {
			add(&v6, ip)
		}
	}
	return append(v4, v6...)
}

// resolveHost performs the one-time bootstrap lookup of an upstream address.
func resolveHost(ctx context.Context, host string) ([]net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []net.IP{ip}, nil
	}
	rctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	return net.DefaultResolver.LookupIP(rctx, "ip", host)
}
