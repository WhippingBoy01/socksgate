package upstream

import (
	"context"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestNewEndpoint(t *testing.T) {
	ep, err := NewEndpoint("res", "socks5://user:pass@proxy.example.com", 0, HealthOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if ep.Server != "proxy.example.com:1080" {
		t.Errorf("server = %q, want default port 1080", ep.Server)
	}
	if ep.Auth == nil || ep.Auth.Username != "user" || ep.Auth.Password != "pass" {
		t.Errorf("auth = %+v", ep.Auth)
	}
	if ep.Weight != 1 {
		t.Errorf("weight = %d, want default 1", ep.Weight)
	}

	if _, err := NewEndpoint("bad", "http://proxy", 1, HealthOptions{}); err == nil {
		t.Error("expected an error for a non-socks5 scheme")
	}
}

func TestDialerBindsInterface(t *testing.T) {
	ep := &Endpoint{Interface: "wg0"}
	if ep.dialer().Control == nil {
		t.Fatal("dialer should bind to the interface")
	}
	ep.Interface = ""
	if ep.dialer().Control != nil {
		t.Fatal("dialer should not bind without an interface")
	}
}

func TestDialHost(t *testing.T) {
	wg := &Endpoint{Kind: KindWireGuard}
	proxy := &Endpoint{Kind: KindSOCKS5}
	ip := net.ParseIP("93.184.216.34")

	if got := dialHost(wg, "example.com", ip); got != "93.184.216.34" {
		t.Errorf("wireguard host = %q, want the original IP", got)
	}
	if got := dialHost(wg, "example.com", nil); got != "example.com" {
		t.Errorf("wireguard host without original IP = %q", got)
	}
	if got := dialHost(proxy, "example.com", ip); got != "example.com" {
		t.Errorf("socks5 host = %q, want the sniffed name", got)
	}
}

func TestDialNamed(t *testing.T) {
	addr, _ := startFakeSocks(t, false, "", "", 0)
	ep := &Endpoint{Name: "fake", Server: addr, healthy: true}
	p := NewPool([]*Endpoint{ep}, Options{DialTimeout: time.Second})

	conn, err := p.DialNamed(context.Background(), "fake", "example.com", 443)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if snap := ep.Snapshot(); snap.Dials != 1 {
		t.Fatalf("dials = %d, want 1", snap.Dials)
	}
	if _, err := p.DialNamed(context.Background(), "nope", "example.com", 443); err == nil {
		t.Fatal("expected an error for an unknown upstream")
	}
}

func TestRecordBytes(t *testing.T) {
	ep := &Endpoint{Name: "x", healthy: true}
	ep.RecordBytes(100, 200)
	ep.RecordBytes(1, 2)
	snap := ep.Snapshot()
	if snap.BytesUp != 101 || snap.BytesDown != 202 {
		t.Fatalf("bytes = %d/%d, want 101/202", snap.BytesUp, snap.BytesDown)
	}
}

func TestHealthTransitions(t *testing.T) {
	opts := HealthOptions{Enabled: true, FailThreshold: 3, SuccessThreshold: 2}
	ep := &Endpoint{Name: "x", Server: "127.0.0.1:1", healthy: true}

	ep.recordCheck(false, 0, io.ErrUnexpectedEOF, opts)
	ep.recordCheck(false, 0, io.ErrUnexpectedEOF, opts)
	if !ep.Healthy() {
		t.Fatal("endpoint became unhealthy before the failure threshold")
	}
	ep.recordCheck(false, 0, io.ErrUnexpectedEOF, opts)
	if ep.Healthy() {
		t.Fatal("endpoint should be unhealthy after the failure threshold")
	}

	ep.recordCheck(true, 10*time.Millisecond, nil, opts)
	if ep.Healthy() {
		t.Fatal("endpoint recovered before the success threshold")
	}
	ep.recordCheck(true, 10*time.Millisecond, nil, opts)
	if !ep.Healthy() {
		t.Fatal("endpoint should recover after the success threshold")
	}
}

func TestSelectionSkipsUnhealthy(t *testing.T) {
	opts := HealthOptions{FailThreshold: 1}
	a := &Endpoint{Name: "a", Weight: 1, healthy: true}
	b := &Endpoint{Name: "b", Weight: 1, healthy: true}
	b.recordCheck(false, 0, io.ErrUnexpectedEOF, opts)
	p := NewPool([]*Endpoint{a, b}, Options{Strategy: "weighted_random", MaxAttempts: 1})

	for range 100 {
		ep := p.pick(nil, "", "", false)
		if ep == nil || ep.Name != "a" {
			t.Fatalf("picked %v, want only healthy endpoint a", ep)
		}
	}
}

func TestSelectionRoundRobin(t *testing.T) {
	a := &Endpoint{Name: "a", Weight: 1, healthy: true}
	b := &Endpoint{Name: "b", Weight: 1, healthy: true}
	p := NewPool([]*Endpoint{a, b}, Options{Strategy: "round_robin", MaxAttempts: 1})

	var got []string
	for range 4 {
		got = append(got, p.pick(nil, "", "", false).Name)
	}
	want := []string{"a", "b", "a", "b"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("round robin = %v, want %v", got, want)
		}
	}
}

func TestSelectionLeastLatency(t *testing.T) {
	a := &Endpoint{Name: "a", Weight: 1, healthy: true, latency: 50 * time.Millisecond}
	b := &Endpoint{Name: "b", Weight: 1, healthy: true, latency: 5 * time.Millisecond}
	p := NewPool([]*Endpoint{a, b}, Options{Strategy: "least_latency", MaxAttempts: 1})
	for range 20 {
		if ep := p.pick(nil, "", "", false); ep.Name != "b" {
			t.Fatalf("picked %s, want b (lowest latency)", ep.Name)
		}
	}
}

func TestSelectionPriority(t *testing.T) {
	primary := &Endpoint{Name: "primary", Weight: 1, Priority: 0, healthy: true}
	backup := &Endpoint{Name: "backup", Weight: 1, Priority: 1, healthy: true}
	p := NewPool([]*Endpoint{backup, primary}, Options{Strategy: "weighted_random", MaxAttempts: 1})

	for range 20 {
		if ep := p.pick(nil, "", "", false); ep.Name != "primary" {
			t.Fatalf("picked %s, want primary", ep.Name)
		}
	}

	primary.recordCheck(false, 0, io.ErrUnexpectedEOF, HealthOptions{FailThreshold: 1})
	for range 20 {
		if ep := p.pick(nil, "", "", false); ep.Name != "backup" {
			t.Fatalf("picked %s, want backup after primary failed", ep.Name)
		}
	}
}

func TestDialThroughSOCKS5(t *testing.T) {
	addr, targets := startFakeSocks(t, false, "", "", 0)
	ep := &Endpoint{Name: "fake", Server: addr, healthy: true}

	conn, err := ep.DialContext(context.Background(), "example.com", 443, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	select {
	case got := <-targets:
		if got != "example.com:443" {
			t.Errorf("target = %q, want example.com:443", got)
		}
	case <-time.After(time.Second):
		t.Fatal("fake server did not receive a request")
	}

	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Errorf("echo = %q", buf)
	}
}

func TestDialThroughSOCKS5Auth(t *testing.T) {
	addr, _ := startFakeSocks(t, true, "alice", "secret", 0)
	ep := &Endpoint{Name: "fake", Server: addr, Auth: &Auth{Username: "alice", Password: "secret"}, healthy: true}
	conn, err := ep.DialContext(context.Background(), "1.2.3.4", 80, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()

	bad := &Endpoint{Name: "bad", Server: addr, Auth: &Auth{Username: "alice", Password: "wrong"}, healthy: true}
	if _, err := bad.DialContext(context.Background(), "1.2.3.4", 80, 2*time.Second); err == nil {
		t.Fatal("expected authentication failure")
	}
}

func TestDialThroughSOCKS5Failure(t *testing.T) {
	addr, _ := startFakeSocks(t, false, "", "", 0x05)
	ep := &Endpoint{Name: "fake", Server: addr, healthy: true}
	_, err := ep.DialContext(context.Background(), "1.2.3.4", 80, 2*time.Second)
	if err == nil {
		t.Fatal("expected a SOCKS5 error")
	}
	var se *Socks5Error
	if !errors.As(err, &se) || se.Code != 0x05 {
		t.Fatalf("error = %v, want Socks5Error with code 5", err)
	}
}

func TestDialServerRacesPinnedAddresses(t *testing.T) {
	echo := startEchoUpstream(t)
	ep := &Endpoint{
		Name:   "multi",
		Server: "unused:0",
		addrs:  []string{deadAddr(t), echo},
	}
	conn, err := ep.dialServer(context.Background(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial with a dead first address: %v", err)
	}
	defer conn.Close()

	conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "hi" {
		t.Fatalf("echo = %q", buf)
	}
}

func TestDialServerAllAddressesFail(t *testing.T) {
	a, b := deadAddr(t), deadAddr(t)
	ep := &Endpoint{Name: "dead", addrs: []string{a, b}}
	start := time.Now()
	_, err := ep.dialServer(context.Background(), 2*time.Second)
	if err == nil {
		t.Fatal("expected all addresses to fail")
	}
	if !strings.Contains(err.Error(), a) || !strings.Contains(err.Error(), b) {
		t.Fatalf("error does not mention both addresses: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("dial took %s, expected it to respect the timeout", elapsed)
	}
}

func startEchoUpstream(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

func deadAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	return addr
}

// startFakeSocks runs a minimal SOCKS5 server that echoes data back after a
// successful CONNECT. It reports the requested target on the returned channel.
func startFakeSocks(t *testing.T, requireAuth bool, user, pass string, reply byte) (string, <-chan string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	targets := make(chan string, 16)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go serveFakeSocks(conn, requireAuth, user, pass, reply, targets)
		}
	}()

	return ln.Addr().String(), targets
}

func serveFakeSocks(conn net.Conn, requireAuth bool, user, pass string, reply byte, targets chan<- string) {
	defer conn.Close()

	hdr := make([]byte, 2)
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(conn, methods); err != nil {
		return
	}
	if requireAuth {
		conn.Write([]byte{0x05, 0x02})
		ah := make([]byte, 2)
		if _, err := io.ReadFull(conn, ah); err != nil {
			return
		}
		u := make([]byte, ah[1])
		io.ReadFull(conn, u)
		pl := make([]byte, 1)
		io.ReadFull(conn, pl)
		p := make([]byte, pl[0])
		io.ReadFull(conn, p)
		status := byte(0x01)
		if string(u) == user && string(p) == pass {
			status = 0x00
		}
		conn.Write([]byte{0x01, status})
		if status != 0 {
			return
		}
	} else {
		conn.Write([]byte{0x05, 0x00})
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		b := make([]byte, 4)
		io.ReadFull(conn, b)
		host = net.IP(b).String()
	case 0x03:
		l := make([]byte, 1)
		io.ReadFull(conn, l)
		b := make([]byte, l[0])
		io.ReadFull(conn, b)
		host = string(b)
	case 0x04:
		b := make([]byte, 16)
		io.ReadFull(conn, b)
		host = net.IP(b).String()
	}
	p := make([]byte, 2)
	io.ReadFull(conn, p)
	port := int(p[0])<<8 | int(p[1])
	select {
	case targets <- net.JoinHostPort(host, strconv.Itoa(port)):
	default:
	}

	if reply != 0 {
		conn.Write([]byte{0x05, reply, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	io.Copy(conn, conn)
}

func TestStickySelection(t *testing.T) {
	a := &Endpoint{Name: "a", Weight: 1, healthy: true}
	b := &Endpoint{Name: "b", Weight: 1, healthy: true}
	p := NewPool([]*Endpoint{a, b}, Options{Strategy: "sticky", StickyTTL: time.Minute, MaxAttempts: 1})

	first := p.pick(nil, "10.0.0.1", "", false)
	for range 20 {
		if got := p.pick(nil, "10.0.0.1", "", false); got != first {
			t.Fatalf("sticky client moved from %s to %s", first.Name, got.Name)
		}
	}

	// A dead sticky upstream is replaced and the new one sticks.
	first.recordCheck(false, 0, io.ErrUnexpectedEOF, HealthOptions{FailThreshold: 1})
	replacement := p.pick(nil, "10.0.0.1", "", false)
	if replacement == first {
		t.Fatal("sticky endpoint was not replaced after becoming unhealthy")
	}
	for range 20 {
		if got := p.pick(nil, "10.0.0.1", "", false); got != replacement {
			t.Fatalf("replacement did not stick: %s vs %s", got.Name, replacement.Name)
		}
	}

	// Different clients can be pinned independently.
	other := p.pick(nil, "10.0.0.2", "", false)
	if other == nil {
		t.Fatal("no endpoint for second client")
	}
}

func TestPruneSticky(t *testing.T) {
	p := NewPool(nil, Options{})
	p.sticky = make(map[string]stickyEntry)
	now := time.Now()
	for i := range 70000 {
		key := net.JoinHostPort("10.0.0.1", strconv.Itoa(i))
		p.sticky[key] = stickyEntry{expires: now.Add(-time.Second)}
	}
	p.pruneStickyLocked(now)
	if len(p.sticky) > 65536 {
		t.Fatalf("sticky map has %d entries after pruning", len(p.sticky))
	}
}

func mustCIDR(t *testing.T, s string) *net.IPNet {
	t.Helper()
	_, n, err := net.ParseCIDR(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestRouteMatching(t *testing.T) {
	p := NewPool(nil, Options{Routes: []Route{
		{Domains: []string{"youtube.com", "googlevideo.com"}, Group: "yt"},
		{Src: []*net.IPNet{mustCIDR(t, "10.0.0.0/24")}, Group: "lan"},
		{Dst: []*net.IPNet{mustCIDR(t, "93.184.216.0/24")}, Ports: []uint16{443}, Group: "cdn"},
		{DSCP: []uint8{46}, Group: "ef"},
	}})

	lanClient := net.ParseIP("10.0.0.5")
	other := net.ParseIP("192.168.1.5")
	tests := []struct {
		host string
		src  net.IP
		dst  net.IP
		port uint16
		dscp uint8
		want string
	}{
		{"rr1---sn-x.googlevideo.com", other, net.ParseIP("1.2.3.4"), 443, 0, "yt"},
		{"www.youtube.com", other, net.ParseIP("1.2.3.4"), 80, 0, "yt"},
		{"example.com", lanClient, net.ParseIP("1.2.3.4"), 443, 0, "lan"},
		{"example.com", other, net.ParseIP("93.184.216.34"), 443, 0, "cdn"},
		{"example.com", other, net.ParseIP("93.184.216.34"), 80, 0, ""},
		{"example.com", other, net.ParseIP("1.2.3.4"), 443, 0, ""},
		{"example.com", other, net.ParseIP("1.2.3.4"), 443, 46, "ef"},
	}
	for _, tt := range tests {
		if got, _ := p.route(tt.host, tt.src, tt.dst, tt.port, tt.dscp); got != tt.want {
			t.Errorf("route(%q, %s, %s, %d, %d) = %q, want %q", tt.host, tt.src, tt.dst, tt.port, tt.dscp, got, tt.want)
		}
	}
}

func TestSelectionByGroup(t *testing.T) {
	a := &Endpoint{Name: "a", Weight: 1, healthy: true, Group: "yt"}
	b := &Endpoint{Name: "b", Weight: 1, healthy: true, Group: "wg"}
	c := &Endpoint{Name: "c", Weight: 1, healthy: true, Group: "wg"}
	p := NewPool([]*Endpoint{a, b, c}, Options{
		Strategy: "round_robin", MaxAttempts: 1, FallbackGroup: "wg",
	})

	for range 10 {
		if ep := p.pick(nil, "client", "yt", false); ep != a {
			t.Fatalf("yt group picked %v, want a", ep)
		}
	}
	for range 10 {
		if ep := p.pick(nil, "client", "wg", false); ep == a {
			t.Fatal("wg group picked the yt upstream")
		}
	}
	// Unknown group falls back to the configured fallback group.
	for range 10 {
		if ep := p.pick(nil, "client", "unknown", false); ep == a {
			t.Fatal("unknown group did not fall back")
		}
	}
}

func TestStickyPerGroup(t *testing.T) {
	a := &Endpoint{Name: "a", Weight: 1, healthy: true, Group: "x"}
	b := &Endpoint{Name: "b", Weight: 1, healthy: true, Group: "y"}
	p := NewPool([]*Endpoint{a, b}, Options{Strategy: "sticky", StickyTTL: time.Minute})

	x := p.pick(nil, "client", "x", false)
	y := p.pick(nil, "client", "y", false)
	if x != a || y != b {
		t.Fatalf("group picks = %v/%v, want a/b", x, y)
	}
	for range 20 {
		if got := p.pick(nil, "client", "x", false); got != a {
			t.Fatalf("group x moved to %v", got)
		}
		if got := p.pick(nil, "client", "y", false); got != b {
			t.Fatalf("group y moved to %v", got)
		}
	}
}

func TestUngroupedIsDefaultPool(t *testing.T) {
	def := &Endpoint{Name: "default", Weight: 1, healthy: true}
	yt := &Endpoint{Name: "yt", Weight: 1, healthy: true, Group: "youtube"}
	p := NewPool([]*Endpoint{yt, def}, Options{Strategy: "round_robin", MaxAttempts: 1})

	for range 20 {
		if ep := p.pick(nil, "", "", false); ep != def {
			t.Fatalf("default pool picked %v, want the ungrouped upstream", ep)
		}
	}
	for range 20 {
		if ep := p.pick(nil, "", "youtube", false); ep != yt {
			t.Fatalf("youtube group picked %v", ep)
		}
	}
	// A matched group with nothing usable falls back to the default pool.
	if ep := p.pick(nil, "", "missing", false); ep != def {
		t.Fatalf("fallback picked %v, want the ungrouped upstream", ep)
	}

	// If everything is grouped, the default lookup falls back to all.
	p2 := NewPool([]*Endpoint{yt}, Options{Strategy: "round_robin", MaxAttempts: 1})
	if ep := p2.pick(nil, "", "", false); ep != yt {
		t.Fatalf("all-grouped fallback picked %v", ep)
	}
}

func TestRecordDestination(t *testing.T) {
	ep := &Endpoint{Name: "x", healthy: true}
	ep.RecordDestination("example.com")
	ep.RecordDestination("example.com")
	ep.RecordDestination("other.example")

	snap := ep.Snapshot()
	if len(snap.TopDestinations) != 2 {
		t.Fatalf("destinations = %+v", snap.TopDestinations)
	}
	if snap.TopDestinations[0].Name != "example.com" || snap.TopDestinations[0].Count != 2 {
		t.Fatalf("top = %+v", snap.TopDestinations[0])
	}

	for i := 0; i < 200; i++ {
		ep.RecordDestination("host" + strconv.Itoa(i) + ".example")
	}
	if len(ep.destinations) > maxDestinations {
		t.Fatalf("destination map grew to %d", len(ep.destinations))
	}
	if got := len(ep.Snapshot().TopDestinations); got != 5 {
		t.Fatalf("top destinations = %d, want 5", got)
	}
}

func TestDrScenario(t *testing.T) {
	sth := &Endpoint{Name: "mullvad-sth-01", Group: "dr", Weight: 1, healthy: true}
	no := &Endpoint{Name: "mullvad-no-01", Weight: 1, healthy: true}
	p := NewPool([]*Endpoint{sth, no}, Options{
		Strategy:    "round_robin",
		MaxAttempts: 2,
		Routes:      []Route{{Domains: []string{"dr.dk"}, Group: "dr"}},
	})
	for _, host := range []string{"www.dr.dk", "api.dr.dk", "asset.dr.dk", "login.dr.dk", "evs.cdp.dr.dk", "dr.dk"} {
		group, _ := p.route(host, nil, net.ParseIP("93.184.216.34"), 443, 0)
		if group != "dr" {
			t.Fatalf("%s routed to %q", host, group)
		}
		if ep := p.pick(nil, "", group, false); ep != sth {
			t.Fatalf("%s picked %v", host, ep)
		}
	}
}
