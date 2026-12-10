package upstream

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// Auth is a SOCKS5 username/password credential.
type Auth struct {
	Username string
	Password string
}

// Socks5Error is an error reported by an upstream SOCKS5 server.
type Socks5Error struct {
	Code byte
	Msg  string
}

func (e *Socks5Error) Error() string {
	return fmt.Sprintf("upstream socks5: %s (code 0x%02x)", e.Msg, e.Code)
}

func replyCodeName(code byte) string {
	switch code {
	case 0x01:
		return "general failure"
	case 0x02:
		return "connection not allowed"
	case 0x03:
		return "network unreachable"
	case 0x04:
		return "host unreachable"
	case 0x05:
		return "connection refused"
	case 0x06:
		return "TTL expired"
	case 0x07:
		return "command not supported"
	case 0x08:
		return "address type not supported"
	default:
		return "unknown error"
	}
}

// dialer returns the dialer used to reach the upstream SOCKS5 server. When
// Interface is set (for example a WireGuard tunnel), the socket is bound to
// it, so the connection to the proxy egresses through that interface.
func (e *Endpoint) dialer() *net.Dialer {
	d := &net.Dialer{KeepAlive: 30 * time.Second}
	if e.Interface != "" {
		d.Control = bindToDevice(e.Interface)
	}
	return d
}

// dialServer connects to one of the upstream's addresses. All pinned
// addresses are raced with a 250 ms stagger (happy-eyeballs style): a dead
// first address cannot consume the whole timeout, and the first successful
// connection wins. At most 8 addresses are tried per dial.
func (e *Endpoint) dialServer(ctx context.Context, timeout time.Duration) (net.Conn, error) {
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	addrs := e.addrs
	if len(addrs) == 0 {
		addrs = []string{e.Server}
	}
	if len(addrs) > 8 {
		addrs = addrs[:8]
	}
	d := e.dialer()
	if len(addrs) == 1 {
		return d.DialContext(ctx, "tcp", addrs[0])
	}

	dialCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type result struct {
		conn net.Conn
		err  error
	}
	results := make(chan result, len(addrs))
	for i, addr := range addrs {
		go func(i int, addr string) {
			if i > 0 {
				timer := time.NewTimer(time.Duration(i) * 250 * time.Millisecond)
				defer timer.Stop()
				select {
				case <-dialCtx.Done():
					results <- result{err: dialCtx.Err()}
					return
				case <-timer.C:
				}
			}
			conn, err := d.DialContext(dialCtx, "tcp", addr)
			if err == nil {
				cancel()
			}
			results <- result{conn: conn, err: err}
		}(i, addr)
	}

	var errs []string
	for range addrs {
		res := <-results
		if res.conn != nil {
			return res.conn, nil
		}
		if res.err != nil {
			errs = append(errs, res.err.Error())
		}
	}
	if len(errs) == 0 {
		return nil, errors.New("all upstream addresses failed")
	}
	// Keep every address error: it shows whether IPv6, IPv4 or both failed.
	return nil, fmt.Errorf("all upstream addresses failed: %s", strings.Join(errs, "; "))
}

// open dials the upstream and completes the SOCKS5 method negotiation.
func (e *Endpoint) open(ctx context.Context, timeout time.Duration) (net.Conn, error) {
	conn, err := e.dialServer(ctx, timeout)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", e.Server, err)
	}
	if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
		conn.Close()
		return nil, err
	}
	if err := e.negotiate(conn); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func (e *Endpoint) negotiate(conn net.Conn) error {
	methods := []byte{0x00}
	if e.Auth != nil {
		methods = []byte{0x02}
	}

	greeting := make([]byte, 0, 2+len(methods))
	greeting = append(greeting, 0x05, byte(len(methods)))
	greeting = append(greeting, methods...)
	if _, err := conn.Write(greeting); err != nil {
		return fmt.Errorf("write greeting: %w", err)
	}

	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fmt.Errorf("read greeting reply: %w", err)
	}
	if resp[0] != 0x05 {
		return fmt.Errorf("upstream speaks SOCKS version %d, want 5", resp[0])
	}

	switch resp[1] {
	case 0x00:
		return nil
	case 0x02:
		if e.Auth == nil {
			return errors.New("upstream requires username/password authentication but none is configured")
		}
		return e.authenticate(conn)
	case 0xff:
		return errors.New("upstream rejected all offered authentication methods")
	default:
		return fmt.Errorf("upstream selected unsupported authentication method 0x%02x", resp[1])
	}
}

func (e *Endpoint) authenticate(conn net.Conn) error {
	if len(e.Auth.Username) > 255 || len(e.Auth.Password) > 255 {
		return errors.New("username/password must be at most 255 bytes")
	}
	req := make([]byte, 0, 3+len(e.Auth.Username)+len(e.Auth.Password))
	req = append(req, 0x01, byte(len(e.Auth.Username)))
	req = append(req, e.Auth.Username...)
	req = append(req, byte(len(e.Auth.Password)))
	req = append(req, e.Auth.Password...)
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("write auth: %w", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return fmt.Errorf("read auth reply: %w", err)
	}
	if resp[1] != 0x00 {
		return errors.New("upstream authentication failed")
	}
	return nil
}

func appendAddress(dst []byte, host string, port uint16) []byte {
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			dst = append(dst, 0x01)
			dst = append(dst, v4...)
		} else {
			dst = append(dst, 0x04)
			dst = append(dst, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			host = host[:255]
		}
		dst = append(dst, 0x03, byte(len(host)))
		dst = append(dst, host...)
	}
	return binary.BigEndian.AppendUint16(dst, port)
}

func (e *Endpoint) connectRequest(conn net.Conn, host string, port uint16) error {
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00)
	req = appendAddress(req, host, port)
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("write connect request: %w", err)
	}

	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return fmt.Errorf("read connect reply: %w", err)
	}
	if hdr[0] != 0x05 {
		return fmt.Errorf("invalid connect reply version %d", hdr[0])
	}
	if hdr[1] != 0x00 {
		return &Socks5Error{Code: hdr[1], Msg: replyCodeName(hdr[1])}
	}

	// Consume the bound address.
	switch hdr[3] {
	case 0x01:
		var addr [4]byte
		if _, err := io.ReadFull(conn, addr[:]); err != nil {
			return err
		}
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return err
		}
		if _, err := io.CopyN(io.Discard, conn, int64(l[0])); err != nil {
			return err
		}
	case 0x04:
		var addr [16]byte
		if _, err := io.ReadFull(conn, addr[:]); err != nil {
			return err
		}
	default:
		return fmt.Errorf("connect reply has unknown address type %d", hdr[3])
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(conn, portBuf[:]); err != nil {
		return err
	}
	return nil
}

// DialContext connects to host:port through this endpoint. For SOCKS5
// endpoints the host name is passed to the proxy unresolved when it is not an
// IP literal. WireGuard endpoints dial through the bound interface.
func (e *Endpoint) DialContext(ctx context.Context, host string, port uint16, timeout time.Duration) (net.Conn, error) {
	if e.Kind == KindWireGuard {
		return e.dialInterface(ctx, host, port, timeout)
	}
	conn, err := e.open(ctx, timeout)
	if err != nil {
		return nil, err
	}
	if err := e.connectRequest(conn, host, port); err != nil {
		conn.Close()
		return nil, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// Handshake connects to the upstream and negotiates authentication without
// issuing a CONNECT. It is used by the "socks5" health probe.
func (e *Endpoint) Handshake(ctx context.Context, timeout time.Duration) (net.Conn, error) {
	conn, err := e.open(ctx, timeout)
	if err != nil {
		return nil, err
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func splitHostPort(addr string) (string, uint16, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return "", 0, fmt.Errorf("invalid port %q: %w", portStr, err)
	}
	return host, uint16(port), nil
}
