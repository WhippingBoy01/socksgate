//go:build linux

// Package integration contains an end-to-end test of the transparent path:
// a client in one network namespace sends TCP through socksgate (main
// namespace) to a target in another namespace, using a local SOCKS5 upstream.
//
// It needs root (CAP_BPF, CAP_NET_ADMIN) and `ip` for the namespace exec, and
// is skipped otherwise.
package integration

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"socksgate/internal/redirect"
	"socksgate/internal/socks"
	"socksgate/internal/upstream"
)

const (
	clientNS = "it-client"
	targetNS = "it-srv"

	clientIP        = "10.10.0.2"
	gatewayIP       = "10.10.0.1"
	targetIP        = "10.20.0.2"
	gatewayTargetIP = "10.20.0.1"
	echoPort        = 5201
)

// TestChild is re-executed inside the namespaces. It does nothing when the
// environment variable is unset.
func TestChild(t *testing.T) {
	switch os.Getenv("SG_IT_CHILD") {
	case "echo":
		ln, err := net.Listen("tcp", targetIP+":"+strconv.Itoa(echoPort))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Println("ECHO_READY")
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
	case "client":
		conn, err := net.DialTimeout("tcp", targetIP+":"+strconv.Itoa(echoPort), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		payload := []byte("hello through the gateway")
		if _, err := conn.Write(payload); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatal(err)
		}
		if string(got) != string(payload) {
			t.Fatalf("echo = %q, want %q", got, payload)
		}
		fmt.Println("CLIENT_OK")
	}
}

// TestTransparentEndToEnd wires up the namespaces and the gateway.
func TestTransparentEndToEnd(t *testing.T) {
	if os.Getenv("SG_IT_CHILD") != "" {
		t.Skip("child mode")
	}
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("requires the ip command")
	}

	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	run := func(args ...string) {
		t.Helper()
		out, err := exec.Command(args[0], args[1:]...).CombinedOutput()
		if err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
	}
	ns := func(name string, args ...string) {
		t.Helper()
		run(append([]string{"ip", "netns", "exec", name}, args...)...)
	}

	cleanup := func() {
		exec.Command("pkill", "-f", "SG_IT_CHILD").Run()
		exec.Command("ip", "netns", "del", clientNS).Run()
		exec.Command("ip", "netns", "del", targetNS).Run()
	}
	cleanup()
	defer cleanup()

	// Namespaces and links.
	run("ip", "netns", "add", clientNS)
	run("ip", "netns", "add", targetNS)
	for _, nsName := range []string{clientNS, targetNS} {
		ns(nsName, "ip", "link", "set", "lo", "up")
	}
	run("ip", "link", "add", "veth-c", "type", "veth", "peer", "name", "veth-gw-c")
	run("ip", "link", "set", "veth-c", "netns", clientNS)
	run("ip", "link", "add", "veth-s", "type", "veth", "peer", "name", "veth-gw-s")
	run("ip", "link", "set", "veth-s", "netns", targetNS)

	ns(clientNS, "ip", "addr", "add", clientIP+"/24", "dev", "veth-c")
	ns(clientNS, "ip", "link", "set", "veth-c", "up")
	ns(clientNS, "ip", "route", "add", "default", "via", gatewayIP)
	ns(targetNS, "ip", "addr", "add", targetIP+"/24", "dev", "veth-s")
	ns(targetNS, "ip", "link", "set", "veth-s", "up")
	ns(targetNS, "ip", "route", "add", "default", "via", gatewayTargetIP)

	run("ip", "addr", "add", gatewayIP+"/24", "dev", "veth-gw-c")
	run("ip", "link", "set", "veth-gw-c", "up")
	run("ip", "addr", "add", gatewayTargetIP+"/24", "dev", "veth-gw-s")
	run("ip", "link", "set", "veth-gw-s", "up")
	run("sysctl", "-q", "-w", "net.ipv4.conf.all.rp_filter=0")

	// Local SOCKS5 upstream.
	socksAddr, err := startSocks5()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { socksAddr.Close() })

	// Intercept listener.
	iface, err := net.InterfaceByName("veth-gw-c")
	if err != nil {
		t.Fatal(err)
	}
	interceptIP := net.ParseIP(gatewayIP).To4()
	ln, err := net.Listen("tcp", gatewayIP+":0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	interceptPort := uint16(ln.Addr().(*net.TCPAddr).Port)

	localIPs, err := localIPv4s()
	if err != nil {
		t.Fatal(err)
	}
	redirector, err := redirect.Attach(redirect.Config{
		Interface:     iface.Name,
		InterceptIP:   interceptIP,
		InterceptPort: interceptPort,
		LocalIPs:      localIPs,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { redirector.Close() })

	endpoint, err := upstream.NewEndpoint("test", "socks5://"+socksAddr.Addr().String(), 1, upstream.HealthOptions{})
	if err != nil {
		t.Fatal(err)
	}
	pool := upstream.NewPool([]*upstream.Endpoint{endpoint}, upstream.Options{
		Strategy: "round_robin", MaxAttempts: 1, DialTimeout: 5 * time.Second,
	})
	server := socks.New(socks.Config{
		Dialer:   pool,
		Resolver: redirector,
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		Metrics:  socks.NewMetrics(),
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = server.Serve(ctx, ln) }()

	// Echo target inside the target namespace.
	echo := exec.Command("ip", "netns", "exec", targetNS, self, "-test.run", "TestChild")
	echo.Env = append(os.Environ(), "SG_IT_CHILD=echo")
	stdout, err := echo.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := echo.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { echo.Process.Kill(); echo.Wait() })

	waitForLine(t, stdout, "ECHO_READY", 5*time.Second)

	// Client inside the client namespace.
	client := exec.Command("ip", "netns", "exec", clientNS, self, "-test.run", "TestChild")
	client.Env = append(os.Environ(), "SG_IT_CHILD=client")
	out, err := client.CombinedOutput()
	if err != nil {
		t.Fatalf("client: %v\n%s", err, out)
	}
	if !containsLine(string(out), "CLIENT_OK") {
		t.Fatalf("client output = %q", out)
	}

	stats, err := redirector.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if stats.RedirectedPackets == 0 || stats.NewFlows == 0 {
		t.Fatalf("eBPF did not redirect traffic: %+v", stats)
	}
	if stats.EgressPackets == 0 {
		t.Fatalf("eBPF did not rewrite replies: %+v", stats)
	}
	t.Logf("eBPF stats: %+v", stats)
}

func localIPv4s() ([]net.IP, error) {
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
			if n, ok := a.(*net.IPNet); ok {
				if v4 := n.IP.To4(); v4 != nil {
					out = append(out, v4)
				}
			}
		}
	}
	return out, nil
}

func waitForLine(t *testing.T, r io.Reader, want string, timeout time.Duration) {
	t.Helper()
	lines := make(chan string, 4)
	go func() {
		scanner := bufio.NewScanner(r)
		for scanner.Scan() {
			lines <- scanner.Text()
		}
	}()
	deadline := time.After(timeout)
	for {
		select {
		case line := <-lines:
			if line == want {
				return
			}
		case <-deadline:
			t.Fatalf("timed out waiting for %q", want)
		}
	}
}

func containsLine(output, want string) bool {
	for _, line := range splitLines(output) {
		if line == want {
			return true
		}
	}
	return false
}

func splitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return out
}

// startSocks5 runs a minimal SOCKS5 CONNECT server on localhost.
func startSocks5() (net.Listener, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serveSocks5(c)
		}
	}()
	return ln, nil
}

func serveSocks5(c net.Conn) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)

	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 5 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}

	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil {
		return
	}
	var host string
	switch req[3] {
	case 1:
		b := make([]byte, 4)
		io.ReadFull(br, b)
		host = net.IP(b).String()
	case 3:
		l := make([]byte, 1)
		io.ReadFull(br, l)
		b := make([]byte, int(l[0]))
		io.ReadFull(br, b)
		host = string(b)
	case 4:
		b := make([]byte, 16)
		io.ReadFull(br, b)
		host = net.IP(b).String()
	default:
		return
	}
	p := make([]byte, 2)
	io.ReadFull(br, p)
	port := binary.BigEndian.Uint16(p)

	dst, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))), 5*time.Second)
	if err != nil {
		c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer dst.Close()
	c.SetDeadline(time.Time{})
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { io.Copy(dst, br); dst.(*net.TCPConn).CloseWrite(); done <- struct{}{} }()
	go func() { io.Copy(c, dst); c.(*net.TCPConn).CloseWrite(); done <- struct{}{} }()
	<-done
	<-done
}
