package upstream

import (
	"context"
	"net"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// bindToDevice returns a net.Dialer control hook that pins the socket to an
// interface (SO_BINDTODEVICE). This sends traffic through an already
// configured WireGuard interface without touching the routing table: the
// routes installed by wg-quick, NetworkManager or similar are used as-is.
func bindToDevice(iface string) func(network, address string, c syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var sockErr error
		if err := c.Control(func(fd uintptr) {
			sockErr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, iface)
		}); err != nil {
			return err
		}
		return sockErr
	}
}

func (e *Endpoint) dialInterface(ctx context.Context, host string, port uint16, timeout time.Duration) (net.Conn, error) {
	d := net.Dialer{
		Timeout:   timeout,
		KeepAlive: 30 * time.Second,
		Control:   bindToDevice(e.Interface),
	}
	return d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(int(port))))
}
