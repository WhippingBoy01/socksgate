// Package icmprelay forwards captured ICMP echo requests through WireGuard
// tunnels.
//
// The eBPF datapath hands echo requests to userspace. The relay opens a raw
// socket bound to a WireGuard interface, sends a new echo request with the
// tunnel address as source, remembers the ICMP id mapping, and sends the
// target's reply back to the client with the original target as source.
package icmprelay

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"socksgate/internal/redirect"
)

const (
	stateTimeout = 30 * time.Second
	maxStates    = 4096
)

type tunnel struct {
	name string
	ip   net.IP
	send int
	recv int
}

type state struct {
	client     net.IP
	target     net.IP
	originalID uint16
	expires    time.Time
}

// Relay sends captured ICMP echo requests through WireGuard tunnels.
type Relay struct {
	logger *slog.Logger
	pick   func() []string

	mu      sync.Mutex
	tunnels map[string]*tunnel
	states  map[uint16]*state
	nextID  uint16
	rr      int
	replyFD int
}

// New creates a relay. pick returns WireGuard interface names, most preferred
// first.
func New(logger *slog.Logger, pick func() []string) (*Relay, error) {
	replyFD, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW)
	if err != nil {
		return nil, fmt.Errorf("raw reply socket: %w", err)
	}
	return &Relay{
		logger:  logger,
		pick:    pick,
		tunnels: make(map[string]*tunnel),
		states:  make(map[uint16]*state),
		replyFD: replyFD,
	}, nil
}

// Close releases all sockets.
func (r *Relay) Close() {
	r.mu.Lock()
	for _, tun := range r.tunnels {
		unix.Close(tun.send)
		unix.Close(tun.recv)
	}
	r.tunnels = map[string]*tunnel{}
	r.mu.Unlock()
	unix.Close(r.replyFD)
}

// Run consumes captured packets until ctx is cancelled.
func (r *Relay) Run(ctx context.Context, packets <-chan redirect.ICMPPacket) {
	go r.sweep(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case pkt, ok := <-packets:
			if !ok {
				return
			}
			r.handle(pkt)
		}
	}
}

func (r *Relay) sweep(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			now := time.Now()
			r.mu.Lock()
			for id, st := range r.states {
				if now.After(st.expires) {
					delete(r.states, id)
				}
			}
			r.mu.Unlock()
		}
	}
}

func (r *Relay) handle(pkt redirect.ICMPPacket) {
	ip := pkt.Data
	if len(ip) < 28 || ip[0]>>4 != 4 || ip[9] != 1 {
		return
	}
	ihl := int(ip[0]&0x0f) * 4
	if ihl < 20 || len(ip) < ihl+8 {
		return
	}
	icmp := ip[ihl:]
	if icmp[0] != 8 { // echo request
		return
	}

	client := net.IP(ip[12:16])
	target := net.IP(ip[16:20])
	originalID := binary.BigEndian.Uint16(icmp[4:6])
	seq := binary.BigEndian.Uint16(icmp[6:8])
	payload := icmp[8:]

	name := r.pickTunnel()
	if name == "" {
		r.logger.Debug("icmp relay: no wireguard tunnel")
		return
	}
	tun, err := r.tunnel(name)
	if err != nil {
		r.logger.Debug("icmp relay: tunnel", "interface", name, "error", err)
		return
	}

	id := r.allocate(client, target, originalID)
	req := buildIPv4(tun.ip, target, buildICMP(8, id, seq, payload))
	if err := unix.Sendto(tun.send, req, 0, &unix.SockaddrInet4{Addr: ip4(target)}); err != nil {
		r.release(id)
		r.logger.Debug("icmp relay: send", "interface", name, "error", err)
	}
}

func (r *Relay) pickTunnel() string {
	names := r.pick()
	if len(names) == 0 {
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rr = (r.rr + 1) % len(names)
	return names[r.rr]
}

func (r *Relay) tunnel(name string) (*tunnel, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if tun := r.tunnels[name]; tun != nil {
		return tun, nil
	}

	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	ip := firstIPv4(iface)
	if ip == nil {
		return nil, errors.New("no IPv4 address")
	}

	send, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW)
	if err != nil {
		return nil, err
	}
	if err := unix.SetsockoptString(send, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, name); err != nil {
		unix.Close(send)
		return nil, err
	}
	recv, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_ICMP)
	if err != nil {
		unix.Close(send)
		return nil, err
	}
	if err := unix.Bind(recv, &unix.SockaddrInet4{Addr: ip4(ip)}); err != nil {
		unix.Close(send)
		unix.Close(recv)
		return nil, err
	}

	tun := &tunnel{name: name, ip: ip, send: send, recv: recv}
	r.tunnels[name] = tun
	go r.receive(tun)
	return tun, nil
}

func (r *Relay) receive(tun *tunnel) {
	buf := make([]byte, 65535)
	for {
		n, _, err := unix.Recvfrom(tun.recv, buf, 0)
		if err != nil {
			return
		}
		if n < 28 || buf[9] != 1 {
			continue
		}
		ihl := int(buf[0]&0x0f) * 4
		if ihl < 20 || n < ihl+8 {
			continue
		}
		icmp := buf[ihl:n]
		if icmp[0] != 0 { // echo reply
			continue
		}

		id := binary.BigEndian.Uint16(icmp[4:6])
		r.mu.Lock()
		st := r.states[id]
		if st != nil {
			delete(r.states, id)
		}
		r.mu.Unlock()
		if st == nil {
			continue
		}

		src := net.IP(buf[12:16])
		if !src.Equal(st.target) {
			continue
		}
		seq := binary.BigEndian.Uint16(icmp[6:8])
		reply := buildIPv4(st.target, st.client, buildICMP(0, st.originalID, seq, icmp[8:]))
		if err := unix.Sendto(r.replyFD, reply, 0, &unix.SockaddrInet4{Addr: ip4(st.client)}); err != nil {
			r.logger.Debug("icmp relay: reply", "error", err)
		}
	}
}

func (r *Relay) allocate(client, target net.IP, originalID uint16) uint16 {
	r.mu.Lock()
	defer r.mu.Unlock()

	if len(r.states) >= maxStates {
		var oldestID uint16
		var oldest time.Time
		for id, st := range r.states {
			if oldest.IsZero() || st.expires.Before(oldest) {
				oldest, oldestID = st.expires, id
			}
		}
		delete(r.states, oldestID)
	}

	for i := 0; i < 65535; i++ {
		r.nextID++
		if _, used := r.states[r.nextID]; used {
			continue
		}
		r.states[r.nextID] = &state{
			client:     append(net.IP(nil), client...),
			target:     append(net.IP(nil), target...),
			originalID: originalID,
			expires:    time.Now().Add(stateTimeout),
		}
		return r.nextID
	}
	return 0
}

func (r *Relay) release(id uint16) {
	r.mu.Lock()
	delete(r.states, id)
	r.mu.Unlock()
}

func ip4(ip net.IP) [4]byte {
	var a [4]byte
	copy(a[:], ip.To4())
	return a
}

func firstIPv4(iface *net.Interface) net.IP {
	addrs, err := iface.Addrs()
	if err != nil {
		return nil
	}
	for _, addr := range addrs {
		if n, ok := addr.(*net.IPNet); ok {
			if v4 := n.IP.To4(); v4 != nil {
				return v4
			}
		}
	}
	return nil
}

func buildICMP(typ byte, id, seq uint16, payload []byte) []byte {
	msg := make([]byte, 8+len(payload))
	msg[0] = typ
	binary.BigEndian.PutUint16(msg[4:6], id)
	binary.BigEndian.PutUint16(msg[6:8], seq)
	copy(msg[8:], payload)
	binary.BigEndian.PutUint16(msg[2:4], checksum(msg))
	return msg
}

func buildIPv4(src, dst net.IP, payload []byte) []byte {
	hdr := make([]byte, 20)
	hdr[0] = 0x45
	binary.BigEndian.PutUint16(hdr[2:4], uint16(20+len(payload)))
	binary.BigEndian.PutUint16(hdr[4:6], uint16(rand.Uint32()))
	hdr[8] = 64
	hdr[9] = 1 // ICMP
	copy(hdr[12:16], src.To4())
	copy(hdr[16:20], dst.To4())
	binary.BigEndian.PutUint16(hdr[10:12], checksum(hdr))
	return append(hdr, payload...)
}

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum > 0xffff {
		sum = (sum >> 16) + (sum & 0xffff)
	}
	return ^uint16(sum)
}
