// Package redirect loads and manages the eBPF programs that deliver
// intercepted TCP traffic to the local SOCKS gateway.
//
// The data plane is intentionally small: TCX-attached classifier programs
// rewrite the destination of intercepted flows on ingress and restore the
// original source on egress. No netfilter, policy routing, iptables or
// nftables is used.
package redirect

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"
)

//go:embed bpf/tc_redirect.o
var objectELF []byte

const (
	mapFlow       = "flow_map"
	mapConfig     = "cfg_map"
	mapLocalIP    = "local_ip_map"
	mapUDPBlock   = "udp_block_map"
	mapUDPEvents  = "udp_events"
	mapICMPEvents = "icmp_events"
	mapStats      = "stats_map"

	progIngress = "tc_ingress"
	progEgress  = "tc_egress"

	// configValueSize matches struct redirect_config in tc_redirect.c.
	configValueSize = 8

	// flowKeySize/flowValueSize match struct flow_key/flow_value.
	flowKeySize   = 8
	flowValueSize = 144
	// upstreamOffset/upstreamLen locate the upstream name in flow_value.
	upstreamOffset = 16
	upstreamLen    = 32
	// domainOffset/domainLen locate the sniffed host name in flow_value.
	domainOffset = 48
	domainLen    = 64
	// groupOffset/groupLen locate the routing group in flow_value.
	groupOffset = 112
	groupLen    = 32
	// dscpOffset locates the IPv4 DSCP byte in flow_value.
	dscpOffset = 6

	// struct icmp_event layout in tc_redirect.c.
	icmpEventSize  = 140
	icmpDataOffset = 12
	icmpDataLen    = 128

	// struct udp_event layout in tc_redirect.c.
	udpEventSize          = 88
	udpEventPayloadOffset = 24
	udpEventPayloadLen    = 64
	udpEventMax           = 256

	statIngress         = 0
	statRedirected      = 1
	statEgress          = 2
	statNewFlows        = 3
	statUDPDropped      = 4
	statUDPPassedBytes  = 5
	statUDPDroppedBytes = 6
	statIPv6Bytes       = 7
	statOtherBytes      = 8
	statICMPBytes       = 9
	statICMPTunneled    = 10
	statICMPDropped     = 11
)

// Config describes where intercepted traffic should be delivered.
type Config struct {
	// Interface is the network interface whose ingress/egress traffic is
	// intercepted. Required.
	Interface string
	// InterceptIP is a local IPv4 address. Redirected packets are rewritten
	// to this address and the intercept listener binds to it.
	InterceptIP net.IP
	// InterceptPort is the TCP port of the intercept listener.
	InterceptPort uint16
	// MaxFlows overrides the flow table size (default 262144).
	MaxFlows uint32
	// BlockUDPPorts drops forwarded UDP to these destination ports.
	BlockUDPPorts []uint16
	// BlockAllUDP drops every forwarded UDP packet.
	BlockAllUDP bool
	// ICMPMode is "direct" (default), "drop" or "tunnel". Tunnel captures
	// echo requests for the userspace relay, which sends them through
	// WireGuard tunnels.
	ICMPMode string
	// LocalIPs are all IPv4 addresses configured on this host. Traffic to
	// them is never intercepted. InterceptIP is added automatically.
	LocalIPs []net.IP
}

// Stats are cumulative packet counters from the eBPF programs.
type Stats struct {
	IngressPackets    uint64
	RedirectedPackets uint64
	EgressPackets     uint64
	NewFlows          uint64
	UDPDropped        uint64
	UDPPassedBytes    uint64
	UDPDroppedBytes   uint64
	IPv6Bytes         uint64
	OtherBytes        uint64
	ICMPBytes         uint64
	ICMPTunneled      uint64
	ICMPDropped       uint64
}

// ICMPPacket is an ICMP echo request captured by the eBPF program.
type ICMPPacket struct {
	SourceIP      net.IP
	DestinationIP net.IP
	// Data is the IPv4 packet starting at the IP header.
	Data []byte
	// Dropped is true when the packet was dropped rather than captured for
	// tunneling.
	Dropped bool
}

// Redirector owns the loaded eBPF collection and its TCX links.
type Redirector struct {
	coll        *ebpf.Collection
	ingress     link.Link
	egress      link.Link
	flow        *ebpf.Map
	stats       *ebpf.Map
	udpBlock    *ebpf.Map
	cfgMap      *ebpf.Map
	localIP     *ebpf.Map
	interceptIP net.IP

	udpReader  *ringbuf.Reader
	udpDone    chan struct{}
	icmpReader *ringbuf.Reader
	icmpDone   chan struct{}
	icmpCh     chan ICMPPacket
	eventsMu   sync.Mutex
	events     []packetSample
}

// PacketEvent is a packet seen on the intercept interface (sampled UDP or a
// captured ICMP echo request).
type PacketEvent struct {
	SourceIP        net.IP  `json:"source_ip"`
	SourcePort      uint16  `json:"source_port"`
	DestinationIP   net.IP  `json:"destination_ip"`
	DestinationPort uint16  `json:"destination_port"`
	Bytes           uint16  `json:"bytes"`
	Action          string  `json:"action"`
	Protocol        string  `json:"protocol"`
	Domain          string  `json:"domain,omitempty"`
	AgeSeconds      float64 `json:"age_seconds"`
}

type packetSample struct {
	ts uint64
	ev PacketEvent
}

// Attach loads the eBPF object, populates its configuration maps and attaches
// ingress and egress programs to the configured interface.
//
// It requires CAP_BPF and CAP_NET_ADMIN (or root) and a kernel with TCX
// support (>= 6.6).
func Attach(cfg Config) (*Redirector, error) {
	ip4 := cfg.InterceptIP.To4()
	if ip4 == nil {
		return nil, fmt.Errorf("intercept IP %q is not an IPv4 address", cfg.InterceptIP)
	}
	if cfg.InterceptPort == 0 {
		return nil, errors.New("intercept port must not be zero")
	}

	iface, err := net.InterfaceByName(cfg.Interface)
	if err != nil {
		return nil, fmt.Errorf("interface %q: %w", cfg.Interface, err)
	}

	// Kernels before 5.11 account eBPF maps to RLIMIT_MEMLOCK. Raise the limit
	// when we are allowed to; newer kernels don't need it.
	memlockErr := rlimit.RemoveMemlock()

	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(objectELF))
	if err != nil {
		return nil, fmt.Errorf("parse eBPF object: %w", err)
	}
	if cfg.MaxFlows > 0 {
		if m := spec.Maps[mapFlow]; m != nil {
			m.MaxEntries = cfg.MaxFlows
		}
	}

	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		var lim unix.Rlimit
		_ = unix.Getrlimit(unix.RLIMIT_MEMLOCK, &lim)
		return nil, fmt.Errorf("load eBPF collection: %w (euid=%d, memlock=%d/%d, raise-memlock=%v; run as root or grant CAP_BPF+CAP_NET_ADMIN)", err, os.Geteuid(), lim.Cur, lim.Max, memlockErr)
	}
	closeColl := true
	defer func() {
		if closeColl {
			coll.Close()
		}
	}()

	if err := configureMaps(coll, cfg, ip4); err != nil {
		return nil, err
	}

	icmpReader, err := ringbuf.NewReader(coll.Maps[mapICMPEvents])
	if err != nil {
		return nil, fmt.Errorf("open ICMP event ring buffer: %w", err)
	}
	closeICMP := true
	defer func() {
		if closeICMP {
			icmpReader.Close()
		}
	}()

	udpReader, err := ringbuf.NewReader(coll.Maps[mapUDPEvents])
	if err != nil {
		return nil, fmt.Errorf("open UDP event ring buffer: %w", err)
	}
	closeReader := true
	defer func() {
		if closeReader {
			udpReader.Close()
		}
	}()

	ingressProg := coll.Programs[progIngress]
	egressProg := coll.Programs[progEgress]
	if ingressProg == nil || egressProg == nil {
		return nil, errors.New("eBPF object is missing tc_ingress/tc_egress")
	}

	// Attach egress first: if a packet were redirected before the egress
	// program is in place, its reply could escape unrewritten.
	egress, err := link.AttachTCX(link.TCXOptions{
		Interface: iface.Index,
		Program:   egressProg,
		Attach:    ebpf.AttachTCXEgress,
	})
	if err != nil {
		return nil, fmt.Errorf("attach egress TCX program to %s: %w", cfg.Interface, err)
	}

	ingress, err := link.AttachTCX(link.TCXOptions{
		Interface: iface.Index,
		Program:   ingressProg,
		Attach:    ebpf.AttachTCXIngress,
	})
	if err != nil {
		egress.Close()
		return nil, fmt.Errorf("attach ingress TCX program to %s: %w", cfg.Interface, err)
	}

	closeColl = false
	closeReader = false
	closeICMP = false
	r := &Redirector{
		coll:        coll,
		ingress:     ingress,
		egress:      egress,
		flow:        coll.Maps[mapFlow],
		stats:       coll.Maps[mapStats],
		udpBlock:    coll.Maps[mapUDPBlock],
		cfgMap:      coll.Maps[mapConfig],
		localIP:     coll.Maps[mapLocalIP],
		interceptIP: ip4,
		udpReader:   udpReader,
		udpDone:     make(chan struct{}),
		icmpReader:  icmpReader,
		icmpDone:    make(chan struct{}),
		icmpCh:      make(chan ICMPPacket, 256),
	}
	go r.readUDPEvents()
	go r.readICMPEvents()
	return r, nil
}

// ICMPPackets streams captured ICMP echo requests to the relay.
func (r *Redirector) ICMPPackets() <-chan ICMPPacket { return r.icmpCh }

func (r *Redirector) readICMPEvents() {
	defer close(r.icmpDone)
	for {
		record, err := r.icmpReader.Read()
		if err != nil {
			return
		}
		pkt := parseICMPEvent(record.RawSample)
		if pkt == nil {
			continue
		}
		action := "tunnel"
		if pkt.Dropped {
			action = "blocked"
		}
		r.eventsMu.Lock()
		r.events = append(r.events, packetSample{ts: monotonicNow(), ev: PacketEvent{
			SourceIP:      pkt.SourceIP,
			DestinationIP: pkt.DestinationIP,
			Bytes:         uint16(len(pkt.Data)),
			Action:        action,
			Protocol:      "icmp",
		}})
		if len(r.events) > udpEventMax {
			r.events = r.events[len(r.events)-udpEventMax:]
		}
		r.eventsMu.Unlock()
		if pkt.Dropped {
			continue
		}
		select {
		case r.icmpCh <- *pkt:
		default: // relay is behind; drop rather than block the reader
		}
	}
}

func parseICMPEvent(raw []byte) *ICMPPacket {
	if len(raw) < icmpEventSize {
		return nil
	}
	n := int(binary.BigEndian.Uint16(raw[8:10]))
	if n > icmpDataLen {
		n = icmpDataLen
	}
	data := make([]byte, n)
	copy(data, raw[icmpDataOffset:icmpDataOffset+n])
	return &ICMPPacket{
		SourceIP:      net.IPv4(raw[0], raw[1], raw[2], raw[3]),
		DestinationIP: net.IPv4(raw[4], raw[5], raw[6], raw[7]),
		Data:          data,
		Dropped:       raw[10] == 0,
	}
}

func (r *Redirector) readUDPEvents() {
	defer close(r.udpDone)
	for {
		record, err := r.udpReader.Read()
		if err != nil {
			return
		}
		ev, ts := parsePacketEvent(record.RawSample)
		if ev == nil {
			continue
		}
		r.eventsMu.Lock()
		r.events = append(r.events, packetSample{ts: ts, ev: *ev})
		if len(r.events) > udpEventMax {
			r.events = r.events[len(r.events)-udpEventMax:]
		}
		r.eventsMu.Unlock()
	}
}

// ICMPModeByte maps a mode name to its datapath value.
func ICMPModeByte(mode string) byte {
	switch mode {
	case "tunnel":
		return 1
	case "drop":
		return 2
	default:
		return 0
	}
}

// SetICMPMode changes the ICMP mode in the eBPF datapath at runtime.
func (r *Redirector) SetICMPMode(mode string) error {
	return r.setConfigByte(6, ICMPModeByte(mode))
}

// setConfigFlag flips one byte of the datapath configuration.
func (r *Redirector) setConfigFlag(offset int, enabled bool) error {
	if enabled {
		return r.setConfigByte(offset, 1)
	}
	return r.setConfigByte(offset, 0)
}

func (r *Redirector) setConfigByte(offset int, v byte) error {
	if r.cfgMap == nil {
		return errors.New("config map unavailable")
	}
	var key uint32
	var value [configValueSize]byte
	if err := r.cfgMap.Lookup(key, value[:]); err != nil {
		return err
	}
	value[offset] = v
	return r.cfgMap.Update(key, value[:], ebpf.UpdateExist)
}

// UpdateLocalIPs synchronises the addresses that must never be intercepted.
// It is called after WireGuard interfaces are created at runtime.
func (r *Redirector) UpdateLocalIPs(ips []net.IP) error {
	if r.localIP == nil {
		return errors.New("local IP map unavailable")
	}
	desired := make(map[string]bool, len(ips)+1)
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			desired[string(v4)] = true
		}
	}
	if v4 := r.interceptIP.To4(); v4 != nil {
		desired[string(v4)] = true
	}

	var stale [][]byte
	key := make([]byte, 4)
	var value [1]byte
	it := r.localIP.Iterate()
	for it.Next(key, value[:]) {
		if !desired[string(key)] {
			stale = append(stale, append([]byte(nil), key...))
		}
	}
	if err := it.Err(); err != nil {
		return err
	}
	for _, k := range stale {
		if err := r.localIP.Delete(k); err != nil {
			return err
		}
	}
	for k := range desired {
		if err := r.localIP.Put([]byte(k), []byte{1}); err != nil {
			return err
		}
	}
	return nil
}

// UpdateUDPBlock replaces the blocked UDP policy at runtime.
func (r *Redirector) UpdateUDPBlock(ports []uint16, all bool) error {
	if r.udpBlock == nil {
		return errors.New("UDP block map unavailable")
	}

	key := make([]byte, 2)
	var value [1]byte
	var keys [][]byte
	it := r.udpBlock.Iterate()
	for it.Next(key, value[:]) {
		keys = append(keys, append([]byte(nil), key...))
	}
	if err := it.Err(); err != nil {
		return err
	}
	for _, k := range keys {
		if err := r.udpBlock.Delete(k); err != nil {
			return err
		}
	}
	for _, port := range ports {
		binary.BigEndian.PutUint16(key, port)
		if err := r.udpBlock.Put(key, []byte{1}); err != nil {
			return err
		}
	}
	return r.setConfigFlag(7, all)
}

// UDPEvents returns the most recent sampled UDP events, newest first.
func (r *Redirector) PacketEvents(limit int) []PacketEvent {
	if limit <= 0 {
		limit = 50
	}
	now := monotonicNow()

	r.eventsMu.Lock()
	defer r.eventsMu.Unlock()
	n := len(r.events)
	if limit > n {
		limit = n
	}
	out := make([]PacketEvent, 0, limit)
	for i := n - 1; i >= n-limit; i-- {
		sample := r.events[i]
		ev := sample.ev
		if now > sample.ts {
			ev.AgeSeconds = float64(now-sample.ts) / 1e9
		}
		out = append(out, ev)
	}
	return out
}

func protoName(n uint8) string {
	switch n {
	case 1:
		return "icmp"
	case 2:
		return "igmp"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 47:
		return "gre"
	case 50:
		return "esp"
	case 51:
		return "ah"
	case 58:
		return "icmpv6"
	case 89:
		return "ospf"
	case 112:
		return "vrrp"
	case 132:
		return "sctp"
	default:
		return fmt.Sprintf("ip %d", n)
	}
}

func parsePacketEvent(raw []byte) (*PacketEvent, uint64) {
	if len(raw) < udpEventSize {
		return nil, 0
	}
	ev := &PacketEvent{
		SourceIP:        net.IPv4(raw[8], raw[9], raw[10], raw[11]),
		DestinationIP:   net.IPv4(raw[12], raw[13], raw[14], raw[15]),
		SourcePort:      binary.BigEndian.Uint16(raw[16:18]),
		DestinationPort: binary.BigEndian.Uint16(raw[18:20]),
		Bytes:           binary.BigEndian.Uint16(raw[20:22]),
	}
	ev.Protocol = protoName(raw[23])
	switch raw[22] {
	case 0:
		ev.Action = "blocked"
	case 1:
		ev.Action = "passed"
	default:
		ev.Action = "unknown"
	}
	if ev.DestinationPort == 53 || ev.SourcePort == 53 {
		ev.Domain = dnsQuestionName(raw[udpEventPayloadOffset : udpEventPayloadOffset+udpEventPayloadLen])
	}
	return ev, binary.NativeEndian.Uint64(raw[0:8])
}

// dnsQuestionName extracts the first question name from a DNS message. It
// only accepts uncompressed labels, which is what questions use.
func dnsQuestionName(msg []byte) string {
	if len(msg) < 12 || binary.BigEndian.Uint16(msg[4:6]) == 0 {
		return ""
	}
	var labels []string
	for i := 12; i < len(msg); {
		l := int(msg[i])
		i++
		if l == 0 {
			return strings.Join(labels, ".")
		}
		if l&0xc0 != 0 || l > 63 || i+l > len(msg) {
			return ""
		}
		labels = append(labels, string(msg[i:i+l]))
		i += l
		if len(labels) > 16 {
			return ""
		}
	}
	return ""
}

func configureMaps(coll *ebpf.Collection, cfg Config, ip4 net.IP) error {
	cfgMap := coll.Maps[mapConfig]
	if cfgMap == nil {
		return errors.New("eBPF object is missing cfg_map")
	}

	var value [configValueSize]byte
	copy(value[0:4], ip4)
	binary.BigEndian.PutUint16(value[4:6], cfg.InterceptPort)
	value[6] = ICMPModeByte(cfg.ICMPMode)
	if cfg.BlockAllUDP {
		value[7] = 1
	}
	if err := cfgMap.Put(uint32(0), value[:]); err != nil {
		return fmt.Errorf("configure cfg_map: %w", err)
	}

	localMap := coll.Maps[mapLocalIP]
	if localMap == nil {
		return errors.New("eBPF object is missing local_ip_map")
	}
	seen := make(map[string]bool)
	addLocal := func(ip net.IP) error {
		v4 := ip.To4()
		if v4 == nil || seen[v4.String()] {
			return nil
		}
		seen[v4.String()] = true
		return localMap.Put([]byte(v4), []byte{1})
	}
	for _, ip := range cfg.LocalIPs {
		if err := addLocal(ip); err != nil {
			return fmt.Errorf("populate local_ip_map: %w", err)
		}
	}
	if err := addLocal(ip4); err != nil {
		return fmt.Errorf("populate local_ip_map: %w", err)
	}

	if len(cfg.BlockUDPPorts) > 0 {
		udpMap := coll.Maps[mapUDPBlock]
		if udpMap == nil {
			return errors.New("eBPF object is missing udp_block_map")
		}
		for _, port := range cfg.BlockUDPPorts {
			var key [2]byte
			binary.BigEndian.PutUint16(key[:], port)
			if err := udpMap.Put(key[:], []byte{1}); err != nil {
				return fmt.Errorf("populate udp_block_map: %w", err)
			}
		}
	}

	return nil
}

// OriginalDestination returns the destination that the client originally
// connected to. peer must be the remote address of a connection accepted by
// the intercept listener.
func (r *Redirector) OriginalDestination(peer net.Addr) (net.TCPAddr, uint8, bool) {
	tcp, ok := peer.(*net.TCPAddr)
	if !ok {
		return net.TCPAddr{}, 0, false
	}
	ip4 := tcp.IP.To4()
	if ip4 == nil {
		return net.TCPAddr{}, 0, false
	}

	var key [8]byte
	copy(key[0:4], ip4)
	binary.BigEndian.PutUint16(key[4:6], uint16(tcp.Port))

	var value [flowValueSize]byte
	if err := r.flow.Lookup(key[:], value[:]); err != nil {
		return net.TCPAddr{}, 0, false
	}

	dst := net.TCPAddr{
		IP:   net.IPv4(value[0], value[1], value[2], value[3]),
		Port: int(binary.BigEndian.Uint16(value[4:6])),
	}
	return dst, value[dscpOffset], true
}

// AnnotateFlow records which upstream (SOCKS5 proxy or WireGuard tunnel) was
// chosen for an intercepted flow and, when sniffing produced one, the host
// name the client asked for. It returns an error if the flow disappeared.
func (r *Redirector) AnnotateFlow(peer net.Addr, upstreamName, domain, group string) error {
	tcp, ok := peer.(*net.TCPAddr)
	if !ok {
		return fmt.Errorf("unsupported peer address %T", peer)
	}
	ip4 := tcp.IP.To4()
	if ip4 == nil {
		return fmt.Errorf("peer %s is not IPv4", peer)
	}

	var key [flowKeySize]byte
	copy(key[0:4], ip4)
	binary.BigEndian.PutUint16(key[4:6], uint16(tcp.Port))

	value := make([]byte, flowValueSize)
	if err := r.flow.Lookup(key[:], value); err != nil {
		return err
	}
	clear(value[upstreamOffset : upstreamOffset+upstreamLen])
	copy(value[upstreamOffset:upstreamOffset+upstreamLen], upstreamName)
	clear(value[domainOffset : domainOffset+domainLen])
	copy(value[domainOffset:domainOffset+domainLen], domain)
	clear(value[groupOffset : groupOffset+groupLen])
	copy(value[groupOffset:groupOffset+groupLen], group)
	return r.flow.Update(key[:], value, ebpf.UpdateExist)
}

// Flow is one entry of the redirect flow table: a client connection and the
// destination it originally asked for.
type Flow struct {
	ClientIP        net.IP  `json:"client_ip"`
	ClientPort      uint16  `json:"client_port"`
	DestinationIP   net.IP  `json:"destination_ip"`
	DestinationPort uint16  `json:"destination_port"`
	Upstream        string  `json:"upstream,omitempty"`
	Group           string  `json:"group,omitempty"`
	Domain          string  `json:"domain,omitempty"`
	DSCP            uint8   `json:"dscp"`
	AgeSeconds      float64 `json:"age_seconds"`
}

// FlowFilter restricts a flow dump. Zero fields match everything. Source and
// destination accept either an exact IP, a CIDR (via the *Net fields) or an
// IP plus port.
type FlowFilter struct {
	Source     net.IP
	SourceNet  *net.IPNet
	SourcePort uint16
	Dest       net.IP
	DestNet    *net.IPNet
	DestPort   uint16
	Upstream   string
	Group      string
	Domain     string
}

func matchAddr(ip net.IP, network *net.IPNet, port uint16, gotIP net.IP, gotPort uint16) bool {
	if port != 0 && gotPort != port {
		return false
	}
	switch {
	case network != nil:
		return network.Contains(gotIP)
	case ip != nil:
		return ip.Equal(gotIP)
	default:
		return true
	}
}

func (f FlowFilter) matches(fl Flow) bool {
	if !matchAddr(f.Source, f.SourceNet, f.SourcePort, fl.ClientIP, fl.ClientPort) {
		return false
	}
	if !matchAddr(f.Dest, f.DestNet, f.DestPort, fl.DestinationIP, fl.DestinationPort) {
		return false
	}
	if f.Upstream != "" && !strings.Contains(strings.ToLower(fl.Upstream), strings.ToLower(f.Upstream)) {
		return false
	}
	if f.Domain != "" && !strings.Contains(strings.ToLower(fl.Domain), strings.ToLower(f.Domain)) {
		return false
	}
	if f.Group != "" && !strings.Contains(strings.ToLower(fl.Group), strings.ToLower(f.Group)) {
		return false
	}
	return true
}

// Flows returns up to limit entries from the redirect flow table matching
// filter. truncated reports that more matching entries exist.
func (r *Redirector) Flows(limit int, filter FlowFilter) (flows []Flow, truncated bool, err error) {
	if limit <= 0 {
		limit = 256
	}
	if r.flow == nil {
		return []Flow{}, false, errors.New("flow map unavailable")
	}

	now := monotonicNow()
	it := r.flow.Iterate()
	key := make([]byte, flowKeySize)
	value := make([]byte, flowValueSize)
	flows = make([]Flow, 0, limit)
	for it.Next(key, value) {
		f := Flow{
			ClientIP:        net.IPv4(key[0], key[1], key[2], key[3]),
			ClientPort:      binary.BigEndian.Uint16(key[4:6]),
			DestinationIP:   net.IPv4(value[0], value[1], value[2], value[3]),
			DestinationPort: binary.BigEndian.Uint16(value[4:6]),
		}
		if ts := binary.NativeEndian.Uint64(value[8:16]); now > ts {
			f.AgeSeconds = float64(now-ts) / 1e9
		}
		f.Upstream = strings.TrimRight(string(value[upstreamOffset:upstreamOffset+upstreamLen]), "\x00")
		f.Domain = strings.TrimRight(string(value[domainOffset:domainOffset+domainLen]), "\x00")
		f.Group = strings.TrimRight(string(value[groupOffset:groupOffset+groupLen]), "\x00")
		f.DSCP = value[dscpOffset]
		if !filter.matches(f) {
			continue
		}
		if len(flows) >= limit {
			truncated = true
			break
		}
		flows = append(flows, f)
	}
	if err := it.Err(); err != nil {
		return nil, false, err
	}
	slices.SortFunc(flows, func(a, b Flow) int {
		if c := bytes.Compare(a.ClientIP, b.ClientIP); c != 0 {
			return c
		}
		return int(a.ClientPort) - int(b.ClientPort)
	})
	return flows, truncated, nil
}

func monotonicNow() uint64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0
	}
	return uint64(ts.Sec)*1_000_000_000 + uint64(ts.Nsec)
}

// Stats reads the per-CPU counters and returns their sum.
func (r *Redirector) Stats() (Stats, error) {
	if r.stats == nil {
		return Stats{}, errors.New("stats map unavailable")
	}
	read := func(idx uint32) (uint64, error) {
		var perCPU []uint64
		if err := r.stats.Lookup(idx, &perCPU); err != nil {
			return 0, err
		}
		var sum uint64
		for _, v := range perCPU {
			sum += v
		}
		return sum, nil
	}

	var s Stats
	var err error
	if s.IngressPackets, err = read(statIngress); err != nil {
		return Stats{}, err
	}
	if s.RedirectedPackets, err = read(statRedirected); err != nil {
		return Stats{}, err
	}
	if s.EgressPackets, err = read(statEgress); err != nil {
		return Stats{}, err
	}
	if s.NewFlows, err = read(statNewFlows); err != nil {
		return Stats{}, err
	}
	if s.UDPDropped, err = read(statUDPDropped); err != nil {
		return Stats{}, err
	}
	if s.UDPPassedBytes, err = read(statUDPPassedBytes); err != nil {
		return Stats{}, err
	}
	if s.UDPDroppedBytes, err = read(statUDPDroppedBytes); err != nil {
		return Stats{}, err
	}
	if s.IPv6Bytes, err = read(statIPv6Bytes); err != nil {
		return Stats{}, err
	}
	if s.OtherBytes, err = read(statOtherBytes); err != nil {
		return Stats{}, err
	}
	if s.ICMPBytes, err = read(statICMPBytes); err != nil {
		return Stats{}, err
	}
	if s.ICMPTunneled, err = read(statICMPTunneled); err != nil {
		return Stats{}, err
	}
	if s.ICMPDropped, err = read(statICMPDropped); err != nil {
		return Stats{}, err
	}
	return s, nil
}

// Close detaches the programs and releases all eBPF resources.
func (r *Redirector) Close() error {
	var errs []error
	if r.udpReader != nil {
		if err := r.udpReader.Close(); err != nil {
			errs = append(errs, err)
		}
		<-r.udpDone
		r.udpReader = nil
	}
	if r.icmpReader != nil {
		if err := r.icmpReader.Close(); err != nil {
			errs = append(errs, err)
		}
		<-r.icmpDone
		r.icmpReader = nil
	}
	if r.egress != nil {
		errs = append(errs, r.egress.Close())
		r.egress = nil
	}
	if r.ingress != nil {
		errs = append(errs, r.ingress.Close())
		r.ingress = nil
	}
	if r.coll != nil {
		r.coll.Close()
		r.coll = nil
	}
	return errors.Join(errs...)
}
