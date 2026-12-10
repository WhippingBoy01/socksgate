package socks

import (
	"bytes"
	"context"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	"socksgate/internal/sniff"
)

func TestServerInterceptRelay(t *testing.T) {
	echo := startEcho(t)
	resolver := &annotatingResolver{staticResolver: staticResolver{addr: echo}}
	dialer := &fakeDialer{bytes: make(chan [2]int64, 1)}
	addr, _ := startServer(t, Config{
		Dialer:   dialer,
		Resolver: resolver,
		Metrics:  NewMetrics(),
	})

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	payload := []byte("transparent bytes")
	conn.Write(payload)
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echo = %q, want %q", got, payload)
	}
	if up := resolver.upstream(); up != "fake" {
		t.Fatalf("recorded upstream = %q, want fake", up)
	}

	conn.Close()
	select {
	case b := <-dialer.bytes:
		if b[0] == 0 && b[1] == 0 {
			t.Fatalf("recorded zero bytes: %v", b)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("relayed bytes were not recorded")
	}
}

func TestServerInterceptUnknownFlow(t *testing.T) {
	addr, _ := startServer(t, Config{
		Dialer:   &fakeDialer{},
		Resolver: staticResolver{},
		Metrics:  NewMetrics(),
	})
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("expected the connection to be closed")
	}
}

func TestServerSniffedHostIsUsed(t *testing.T) {
	echo := startEcho(t)
	calls := make(chan string, 1)
	resolver := &annotatingResolver{
		staticResolver: staticResolver{addr: "93.184.216.34:443", dscp: 46},
		annotated:      make(chan struct{}, 1),
	}
	dialer := &fakeDialer{addr: echo, calls: calls, group: "yt", dest: make(chan string, 1)}
	addr, _ := startServer(t, Config{
		Dialer:   dialer,
		Resolver: resolver,
		Sniff:    &sniff.Options{Timeout: time.Second, MaxBytes: 4096},
		Metrics:  NewMetrics(),
	})

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	req := []byte("GET / HTTP/1.1\r\nHost: sniffed.example\r\n\r\n")
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}

	select {
	case got := <-calls:
		if got != "sniffed.example:443" {
			t.Fatalf("dialed %q, want sniffed.example:443", got)
		}
		if !dialer.clientIP.IsLoopback() {
			t.Fatalf("client IP = %v, want loopback", dialer.clientIP)
		}
		if dialer.dscp != 46 {
			t.Fatalf("dscp = %d, want 46", dialer.dscp)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("dialer was not called")
	}
	select {
	case <-resolver.annotated:
	case <-time.After(2 * time.Second):
		t.Fatal("flow metadata was not recorded")
	}
	if got := resolver.domain(); got != "sniffed.example" {
		t.Fatalf("recorded domain = %q, want sniffed.example", got)
	}
	if got := resolver.group(); got != "yt" {
		t.Fatalf("recorded group = %q, want yt", got)
	}
	select {
	case got := <-dialer.dest:
		if got != "sniffed.example" {
			t.Fatalf("recorded destination = %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("destination was not recorded")
	}
}

// ---- test helpers -------------------------------------------------------

type fakeDialer struct {
	addr     string
	calls    chan string
	bytes    chan [2]int64
	clientIP net.IP
	dscp     uint8
	group    string
	dest     chan string
}

func (d *fakeDialer) RecordDestination(_, host string) {
	if d.dest != nil {
		d.dest <- host
	}
}

func (d *fakeDialer) UpstreamGroup(string) string { return d.group }

func (d *fakeDialer) RecordBytes(_ string, up, down int64) {
	if d.bytes != nil {
		d.bytes <- [2]int64{up, down}
	}
}

func (d *fakeDialer) DialContext(ctx context.Context, host string, port uint16, _, clientIP net.IP, dscp uint8) (net.Conn, string, error) {
	d.clientIP = clientIP
	d.dscp = dscp
	if d.calls != nil {
		d.calls <- net.JoinHostPort(host, strconv.Itoa(int(port)))
	}
	target := d.addr
	if target == "" {
		target = net.JoinHostPort(host, strconv.Itoa(int(port)))
	}
	conn, err := net.Dial("tcp", target)
	return conn, "fake", err
}

type annotatingResolver struct {
	staticResolver
	mu        sync.Mutex
	got       string
	gotDomain string
	gotGroup  string
	annotated chan struct{}
}

func (r *annotatingResolver) AnnotateFlow(_ net.Addr, upstream, domain, group string) error {
	r.mu.Lock()
	r.got = upstream
	r.gotDomain = domain
	r.gotGroup = group
	r.mu.Unlock()
	if r.annotated != nil {
		select {
		case r.annotated <- struct{}{}:
		default:
		}
	}
	return nil
}

func (r *annotatingResolver) upstream() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.got
}

func (r *annotatingResolver) domain() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.gotDomain
}

func (r *annotatingResolver) group() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.gotGroup
}

type staticResolver struct {
	addr string
	dscp uint8
}

func (r staticResolver) OriginalDestination(peer net.Addr) (net.TCPAddr, uint8, bool) {
	if r.addr == "" {
		return net.TCPAddr{}, 0, false
	}
	a, err := net.ResolveTCPAddr("tcp", r.addr)
	if err != nil {
		return net.TCPAddr{}, 0, false
	}
	return *a, r.dscp, true
}

func startEcho(t *testing.T) string {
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

func startServer(t *testing.T, cfg Config) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	srv := New(cfg)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if err := srv.Serve(ctx, ln); err != nil {
			t.Errorf("Serve: %v", err)
		}
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return ln.Addr().String(), cancel
}

func TestServerMaxConnections(t *testing.T) {
	echo := startEcho(t)
	metrics := NewMetrics()
	addr, _ := startServer(t, Config{
		Dialer:         &fakeDialer{},
		Resolver:       staticResolver{addr: echo},
		Metrics:        metrics,
		MaxConnections: 1,
	})

	first, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if _, err := first.Write([]byte("a")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 1)
	if _, err := io.ReadFull(first, buf); err != nil {
		t.Fatal(err)
	}

	second, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	second.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := second.Read(buf); err == nil {
		t.Fatal("second connection should have been rejected")
	}
	if got := metrics.Rejected.Load(); got != 1 {
		t.Fatalf("rejected = %d, want 1", got)
	}

	// The first connection must keep working.
	if _, err := first.Write([]byte("b")); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(first, buf); err != nil {
		t.Fatal(err)
	}
}
