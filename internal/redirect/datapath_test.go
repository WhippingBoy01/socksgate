//go:build linux

package redirect

import (
	"bytes"
	"encoding/binary"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/ringbuf"
	"github.com/cilium/ebpf/rlimit"
)

// TestTCDataPath runs the compiled TC programs with BPF_PROG_TEST_RUN and
// verifies the address/port rewriting and checksum fixups. It needs root (or
// CAP_BPF+CAP_NET_ADMIN); without privileges it is skipped.
func TestTCDataPath(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	_ = rlimit.RemoveMemlock()

	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(objectELF))
	if err != nil {
		t.Fatal(err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		if strings.Contains(err.Error(), "operation not permitted") {
			t.Skipf("eBPF not permitted here: %v", err)
		}
		t.Fatal(err)
	}
	defer coll.Close()

	const (
		interceptPort = 15001
		clientPort    = 54321
		targetPort    = 443
	)
	interceptIP := net.ParseIP("192.0.2.10").To4()
	clientIP := net.ParseIP("203.0.113.7").To4()
	targetIP := net.ParseIP("93.184.216.34").To4()

	if err := configureMaps(coll, Config{
		Interface:     "lo",
		InterceptIP:   interceptIP,
		InterceptPort: interceptPort,
		BlockUDPPorts: []uint16{443},
		LocalIPs:      []net.IP{net.ParseIP("127.0.0.1")},
	}, interceptIP); err != nil {
		t.Fatal(err)
	}

	ingress := coll.Programs[progIngress]
	if ingress == nil {
		t.Fatal("missing ingress program")
	}
	syn := buildTCPPacket(clientIP, clientPort, targetIP, targetPort, tcpFlagSYN)
	setDSCP(syn, 46)
	ret, out, err := ingress.Test(syn)
	if err != nil {
		t.Fatalf("run ingress: %v", err)
	}
	if ret != 0 {
		t.Fatalf("ingress returned %d, want TC_ACT_OK", ret)
	}

	got := parseIPv4TCP(t, out)
	if !got.dstIP.Equal(interceptIP) || got.dstPort != interceptPort {
		t.Errorf("ingress rewrote to %s:%d, want %s:%d", got.dstIP, got.dstPort, interceptIP, interceptPort)
	}
	if !got.srcIP.Equal(clientIP) || got.srcPort != clientPort {
		t.Errorf("ingress changed source to %s:%d", got.srcIP, got.srcPort)
	}
	verifyChecksums(t, out)

	// The proxy must be able to recover the original destination from the
	// flow map using the peer address.
	flow := coll.Maps[mapFlow]
	var key [8]byte
	copy(key[0:4], clientIP)
	binary.BigEndian.PutUint16(key[4:6], clientPort)
	var value [flowValueSize]byte
	if err := flow.Lookup(key[:], value[:]); err != nil {
		t.Fatalf("flow lookup: %v", err)
	}
	if gotDst := net.IPv4(value[0], value[1], value[2], value[3]); !gotDst.Equal(targetIP) {
		t.Errorf("flow destination = %s, want %s", gotDst, targetIP)
	}
	if gotPort := binary.BigEndian.Uint16(value[4:6]); gotPort != targetPort {
		t.Errorf("flow port = %d, want %d", gotPort, targetPort)
	}
	if value[dscpOffset] != 46 {
		t.Errorf("flow DSCP = %d, want 46", value[dscpOffset])
	}

	// The debug flow dump must expose the same entry to SIGUSR1.
	r := &Redirector{flow: flow}
	flows, truncated, err := r.Flows(10, FlowFilter{})
	if err != nil {
		t.Fatalf("flow dump: %v", err)
	}
	if truncated {
		t.Error("flow dump unexpectedly truncated")
	}
	if len(flows) != 1 {
		t.Fatalf("flow dump returned %d entries, want 1", len(flows))
	}
	if !flows[0].ClientIP.Equal(clientIP) || flows[0].ClientPort != clientPort ||
		!flows[0].DestinationIP.Equal(targetIP) || flows[0].DestinationPort != targetPort {
		t.Errorf("flow dump entry = %+v", flows[0])
	}
	if flows[0].DSCP != 46 {
		t.Errorf("flow dump DSCP = %d, want 46", flows[0].DSCP)
	}

	peer := &net.TCPAddr{IP: clientIP, Port: clientPort}
	if dst, dscp, ok := r.OriginalDestination(peer); !ok || !dst.IP.Equal(targetIP) || dscp != 46 {
		t.Errorf("OriginalDestination = %v, %d, %v", dst, dscp, ok)
	}

	// Userspace records the chosen upstream in the same flow entry.
	if err := r.AnnotateFlow(peer, "upstream-a", "example.com", "yt"); err != nil {
		t.Fatalf("annotate flow: %v", err)
	}
	flows, _, err = r.Flows(10, FlowFilter{})
	if err != nil {
		t.Fatal(err)
	}
	if len(flows) != 1 || flows[0].Upstream != "upstream-a" || flows[0].Domain != "example.com" || flows[0].Group != "yt" {
		t.Fatalf("flow metadata = %+v, want upstream-a/example.com/yt", flows)
	}

	// Filters: upstream substring, source and destination CIDR/port.
	if got, _, err := r.Flows(10, FlowFilter{Upstream: "upstream"}); err != nil || len(got) != 1 {
		t.Fatalf("upstream filter: %v %v", got, err)
	}
	if got, _, err := r.Flows(10, FlowFilter{Upstream: "other"}); err != nil || len(got) != 0 {
		t.Fatalf("upstream filter should not match: %v %v", got, err)
	}
	if got, _, err := r.Flows(10, FlowFilter{Domain: "EXAMPLE"}); err != nil || len(got) != 1 {
		t.Fatalf("domain filter: %v %v", got, err)
	}
	if got, _, err := r.Flows(10, FlowFilter{Group: "YT"}); err != nil || len(got) != 1 {
		t.Fatalf("group filter: %v %v", got, err)
	}
	if got, _, err := r.Flows(10, FlowFilter{Group: "other"}); err != nil || len(got) != 0 {
		t.Fatalf("group filter should not match: %v %v", got, err)
	}
	if got, _, err := r.Flows(10, FlowFilter{Source: clientIP, SourcePort: clientPort}); err != nil || len(got) != 1 {
		t.Fatalf("source filter: %v %v", got, err)
	}
	_, dstNet, _ := net.ParseCIDR("93.184.216.0/24")
	if got, _, err := r.Flows(10, FlowFilter{DestNet: dstNet, DestPort: targetPort}); err != nil || len(got) != 1 {
		t.Fatalf("destination filter: %v %v", got, err)
	}
	if got, _, err := r.Flows(10, FlowFilter{Dest: net.ParseIP("10.0.0.1")}); err != nil || len(got) != 0 {
		t.Fatalf("destination filter should not match: %v %v", got, err)
	}

	// Forwarded UDP to a blocked port is dropped, other UDP is not, and
	// traffic to the host itself is never dropped.
	if ret, _, err := ingress.Test(buildUDPPacket(clientIP, 4444, targetIP, 443)); err != nil || ret != 2 {
		t.Fatalf("UDP/443: ret=%d err=%v, want TC_ACT_SHOT", ret, err)
	}
	if ret, _, err := ingress.Test(buildUDPPacket(clientIP, 4444, targetIP, 53)); err != nil || ret != 0 {
		t.Fatalf("UDP/53: ret=%d err=%v, want TC_ACT_OK", ret, err)
	}
	if ret, _, err := ingress.Test(buildUDPPacket(clientIP, 4444, interceptIP, 443)); err != nil || ret != 0 {
		t.Fatalf("local UDP/443: ret=%d err=%v, want TC_ACT_OK", ret, err)
	}
	ipv6 := buildIPv6Packet()
	if ret, _, err := ingress.Test(ipv6); err != nil || ret != 0 {
		t.Fatalf("IPv6: ret=%d err=%v, want TC_ACT_OK", ret, err)
	}
	icmp := buildICMPPacket(clientIP, targetIP)
	if ret, _, err := ingress.Test(icmp); err != nil || ret != 0 {
		t.Fatalf("ICMP: ret=%d err=%v, want TC_ACT_OK", ret, err)
	}
	rs := &Redirector{flow: flow, stats: coll.Maps[mapStats], udpBlock: coll.Maps[mapUDPBlock], cfgMap: coll.Maps[mapConfig], localIP: coll.Maps[mapLocalIP], interceptIP: interceptIP}
	st, err := rs.Stats()
	if err != nil {
		t.Fatal(err)
	}
	if st.UDPDropped != 1 {
		t.Errorf("UDP dropped counter = %d, want 1", st.UDPDropped)
	}

	// The blocked packet must also produce a ring buffer event.
	rb, err := ringbuf.NewReader(coll.Maps[mapUDPEvents])
	if err != nil {
		t.Fatal(err)
	}
	defer rb.Close()
	rb.SetDeadline(time.Now().Add(2 * time.Second))
	record, err := rb.Read()
	if err != nil {
		t.Fatalf("read UDP event: %v", err)
	}
	ev, _ := parsePacketEvent(record.RawSample)
	if ev == nil || ev.Action != "blocked" || ev.DestinationPort != 443 || ev.SourcePort != 4444 {
		t.Fatalf("UDP event = %+v", ev)
	}

	// Other IPv4 protocols are sampled into the same stream with their
	// protocol name.
	gre := buildGREPacket(clientIP, targetIP)
	for i := 0; i < 64; i++ {
		if _, _, err := ingress.Test(gre); err != nil {
			t.Fatal(err)
		}
	}
	rb.SetDeadline(time.Now().Add(2 * time.Second))
	record, err = rb.Read()
	if err != nil {
		t.Fatalf("read GRE event: %v", err)
	}
	greEvent, _ := parsePacketEvent(record.RawSample)
	if greEvent == nil || greEvent.Protocol != "gre" {
		t.Fatalf("GRE event = %+v", greEvent)
	}
	if st.UDPPassedBytes != 42 {
		t.Errorf("UDP passed bytes = %d, want 42", st.UDPPassedBytes)
	}
	if st.UDPDroppedBytes != 42 {
		t.Errorf("UDP dropped bytes = %d, want 42", st.UDPDroppedBytes)
	}
	if st.IPv6Bytes != uint64(len(ipv6)) {
		t.Errorf("IPv6 bytes = %d, want %d", st.IPv6Bytes, len(ipv6))
	}
	if st.ICMPBytes != uint64(len(icmp)) {
		t.Errorf("ICMP bytes = %d, want %d", st.ICMPBytes, len(icmp))
	}

	// Blocked ports can be replaced while running.
	if err := rs.UpdateUDPBlock([]uint16{53}, false); err != nil {
		t.Fatal(err)
	}
	if ret, _, err := ingress.Test(buildUDPPacket(clientIP, 4445, targetIP, 53)); err != nil || ret != 2 {
		t.Fatalf("UDP/53 after update: ret=%d err=%v, want TC_ACT_SHOT", ret, err)
	}
	if ret, _, err := ingress.Test(buildUDPPacket(clientIP, 4446, targetIP, 443)); err != nil || ret != 0 {
		t.Fatalf("UDP/443 after update: ret=%d err=%v, want TC_ACT_OK", ret, err)
	}
	if err := rs.UpdateUDPBlock(nil, true); err != nil {
		t.Fatal(err)
	}
	if ret, _, err := ingress.Test(buildUDPPacket(clientIP, 4447, targetIP, 4443)); err != nil || ret != 2 {
		t.Fatalf("UDP with block_all_udp: ret=%d err=%v, want TC_ACT_SHOT", ret, err)
	}

	// ICMP capture can be toggled at runtime.
	if ret, _, err := ingress.Test(buildICMPPacket(clientIP, targetIP)); err != nil || ret != 0 {
		t.Fatalf("ICMP before toggle: ret=%d err=%v, want TC_ACT_OK", ret, err)
	}
	icmpRB, err := ringbuf.NewReader(coll.Maps[mapICMPEvents])
	if err != nil {
		t.Fatal(err)
	}
	defer icmpRB.Close()

	if err := rs.SetICMPMode("tunnel"); err != nil {
		t.Fatal(err)
	}
	if ret, _, err := ingress.Test(buildICMPPacket(clientIP, targetIP)); err != nil || ret != 2 {
		t.Fatalf("ICMP after toggle: ret=%d err=%v, want TC_ACT_SHOT", ret, err)
	}
	icmpRB.SetDeadline(time.Now().Add(2 * time.Second))
	rec, err := icmpRB.Read()
	if err != nil {
		t.Fatalf("read tunnel ICMP event: %v", err)
	}
	if ev := parseICMPEvent(rec.RawSample); ev == nil || ev.Dropped {
		t.Fatalf("tunnel event = %+v", ev)
	}

	if err := rs.SetICMPMode("drop"); err != nil {
		t.Fatal(err)
	}
	if ret, _, err := ingress.Test(buildICMPPacket(clientIP, targetIP)); err != nil || ret != 2 {
		t.Fatalf("ICMP in drop mode: ret=%d err=%v, want TC_ACT_SHOT", ret, err)
	}
	icmpRB.SetDeadline(time.Now().Add(2 * time.Second))
	rec, err = icmpRB.Read()
	if err != nil {
		t.Fatalf("read dropped ICMP event: %v", err)
	}
	if ev := parseICMPEvent(rec.RawSample); ev == nil || !ev.Dropped {
		t.Fatalf("drop event = %+v", ev)
	}
	if err := rs.SetICMPMode("direct"); err != nil {
		t.Fatal(err)
	}
	if ret, _, err := ingress.Test(buildICMPPacket(clientIP, targetIP)); err != nil || ret != 0 {
		t.Fatalf("ICMP in direct mode: ret=%d err=%v, want TC_ACT_OK", ret, err)
	}

	// A newly created tunnel address becomes local and is no longer
	// intercepted.
	newLocal := net.ParseIP("198.51.100.1").To4()
	_, out, err = ingress.Test(buildTCPPacket(clientIP, 6001, newLocal, 443, tcpFlagSYN))
	if err != nil {
		t.Fatal(err)
	}
	if got := parseIPv4TCP(t, out); !got.dstIP.Equal(interceptIP) {
		t.Fatalf("before UpdateLocalIPs: dst = %s, want the intercept address", got.dstIP)
	}
	if err := rs.UpdateLocalIPs([]net.IP{newLocal}); err != nil {
		t.Fatal(err)
	}
	_, out, err = ingress.Test(buildTCPPacket(clientIP, 6002, newLocal, 443, tcpFlagSYN))
	if err != nil {
		t.Fatal(err)
	}
	if got := parseIPv4TCP(t, out); !got.dstIP.Equal(newLocal) {
		t.Fatalf("after UpdateLocalIPs: dst = %s, want %s", got.dstIP, newLocal)
	}

	egress := coll.Programs[progEgress]
	if egress == nil {
		t.Fatal("missing egress program")
	}
	reply := buildTCPPacket(interceptIP, interceptPort, clientIP, clientPort, tcpFlagACK)
	ret, out, err = egress.Test(reply)
	if err != nil {
		t.Fatalf("run egress: %v", err)
	}
	if ret != 0 {
		t.Fatalf("egress returned %d, want TC_ACT_OK", ret)
	}
	got = parseIPv4TCP(t, out)
	if !got.srcIP.Equal(targetIP) || got.srcPort != targetPort {
		t.Errorf("egress rewrote source to %s:%d, want %s:%d", got.srcIP, got.srcPort, targetIP, targetPort)
	}
	if !got.dstIP.Equal(clientIP) || got.dstPort != clientPort {
		t.Errorf("egress changed destination to %s:%d", got.dstIP, got.dstPort)
	}
	verifyChecksums(t, out)

	// A packet from another local socket must not be rewritten.
	other := buildTCPPacket(interceptIP, 9999, clientIP, clientPort, tcpFlagACK)
	_, out, err = egress.Test(other)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, other) {
		t.Error("egress modified a packet that did not originate from the intercept listener")
	}
}

const (
	tcpFlagACK = 0x10
	tcpFlagSYN = 0x02
)

type parsedPacket struct {
	srcIP, dstIP     net.IP
	srcPort, dstPort uint16
}

func parseIPv4TCP(t *testing.T, pkt []byte) parsedPacket {
	t.Helper()
	if len(pkt) < 14+20+20 {
		t.Fatalf("short packet: %d bytes", len(pkt))
	}
	ip := pkt[14:]
	tcp := ip[20:]
	return parsedPacket{
		srcIP:   net.IP(ip[12:16]),
		dstIP:   net.IP(ip[16:20]),
		srcPort: binary.BigEndian.Uint16(tcp[0:2]),
		dstPort: binary.BigEndian.Uint16(tcp[2:4]),
	}
}

func buildTCPPacket(srcIP net.IP, srcPort uint16, dstIP net.IP, dstPort uint16, flags uint8) []byte {
	const ipLen, tcpLen = 20, 20
	pkt := make([]byte, 14+ipLen+tcpLen)

	// Ethernet
	binary.BigEndian.PutUint16(pkt[12:14], 0x0800)

	ip := pkt[14 : 14+ipLen]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], ipLen+tcpLen)
	binary.BigEndian.PutUint16(ip[4:6], 0x1234)
	ip[8] = 64
	ip[9] = 6 // TCP
	copy(ip[12:16], srcIP.To4())
	copy(ip[16:20], dstIP.To4())
	binary.BigEndian.PutUint16(ip[10:12], checksum(ip))

	tcp := pkt[14+ipLen:]
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], 1)
	tcp[12] = 5 << 4
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	binary.BigEndian.PutUint16(tcp[16:18], tcpChecksum(ip, tcp))
	return pkt
}

// verifyChecksums checks the IPv4 and TCP checksums of a packet in place.
func verifyChecksums(t *testing.T, pkt []byte) {
	t.Helper()
	ip := pkt[14:34]
	tcp := pkt[34:]
	ipCopy := append([]byte(nil), ip...)
	ipCopy[10], ipCopy[11] = 0, 0
	if got, want := binary.BigEndian.Uint16(ip[10:12]), checksum(ipCopy); got != want {
		t.Errorf("IPv4 checksum = 0x%04x, want 0x%04x", got, want)
	}
	if got, want := binary.BigEndian.Uint16(tcp[16:18]), tcpChecksum(ip, tcp); got != want {
		t.Errorf("TCP checksum = 0x%04x, want 0x%04x", got, want)
	}
}

func tcpChecksum(ip, tcp []byte) uint16 {
	pseudo := make([]byte, 12)
	copy(pseudo[0:4], ip[12:16])
	copy(pseudo[4:8], ip[16:20])
	pseudo[9] = 6
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(tcp)))
	segment := make([]byte, 0, len(pseudo)+len(tcp))
	segment = append(segment, pseudo...)
	segment = append(segment, tcp...)
	segment[12+16], segment[12+17] = 0, 0 // zero the checksum field
	return checksum(segment)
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

func buildUDPPacket(srcIP net.IP, srcPort uint16, dstIP net.IP, dstPort uint16) []byte {
	const ipLen, udpLen = 20, 8
	pkt := make([]byte, 14+ipLen+udpLen)
	binary.BigEndian.PutUint16(pkt[12:14], 0x0800)

	ip := pkt[14 : 14+ipLen]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], ipLen+udpLen)
	ip[8] = 64
	ip[9] = 17 // UDP
	copy(ip[12:16], srcIP.To4())
	copy(ip[16:20], dstIP.To4())
	binary.BigEndian.PutUint16(ip[10:12], checksum(ip))

	udp := pkt[14+ipLen:]
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], udpLen)
	return pkt
}

func setDSCP(pkt []byte, dscp uint8) {
	ip := pkt[14:34]
	ip[1] = dscp << 2
	ip[10], ip[11] = 0, 0
	binary.BigEndian.PutUint16(ip[10:12], checksum(ip))
}

func buildIPv6Packet() []byte {
	pkt := make([]byte, 14+40)
	binary.BigEndian.PutUint16(pkt[12:14], 0x86dd)
	ip := pkt[14:]
	ip[0] = 0x60
	ip[6] = 59 // no next header
	ip[7] = 64
	copy(ip[8:24], net.ParseIP("2001:db8::1").To16())
	copy(ip[24:40], net.ParseIP("2001:db8::2").To16())
	return pkt
}

// TestUDPBlockWildcard checks that port 0 means "all forwarded UDP".
func TestUDPBlockWildcard(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	_ = rlimit.RemoveMemlock()

	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(objectELF))
	if err != nil {
		t.Fatal(err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatal(err)
	}
	defer coll.Close()

	interceptIP := net.ParseIP("192.0.2.10").To4()
	if err := configureMaps(coll, Config{
		Interface:     "lo",
		InterceptIP:   interceptIP,
		InterceptPort: 15001,
		BlockAllUDP:   true,
		LocalIPs:      []net.IP{net.ParseIP("127.0.0.1")},
	}, interceptIP); err != nil {
		t.Fatal(err)
	}

	ingress := coll.Programs[progIngress]
	pkt := buildUDPPacket(net.ParseIP("203.0.113.7").To4(), 4444, net.ParseIP("8.8.8.8").To4(), 53)
	ret, _, err := ingress.Test(pkt)
	if err != nil {
		t.Fatal(err)
	}
	if ret != 2 {
		t.Fatalf("wildcard block: ret=%d, want TC_ACT_SHOT", ret)
	}
}

func buildICMPPacket(srcIP, dstIP net.IP) []byte {
	const ipLen, icmpLen = 20, 8
	pkt := make([]byte, 14+ipLen+icmpLen)
	binary.BigEndian.PutUint16(pkt[12:14], 0x0800)
	ip := pkt[14 : 14+ipLen]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], ipLen+icmpLen)
	ip[8] = 64
	ip[9] = 1 // ICMP
	copy(ip[12:16], srcIP.To4())
	copy(ip[16:20], dstIP.To4())
	binary.BigEndian.PutUint16(ip[10:12], checksum(ip))
	icmp := pkt[14+ipLen:]
	icmp[0] = 8 // echo request
	return pkt
}

// TestICMPTunnelCapture checks that tunnel_icmp hands echo requests to
// userspace and leaves local ICMP alone.
func TestICMPTunnelCapture(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root")
	}
	_ = rlimit.RemoveMemlock()

	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(objectELF))
	if err != nil {
		t.Fatal(err)
	}
	coll, err := ebpf.NewCollection(spec)
	if err != nil {
		t.Fatal(err)
	}
	defer coll.Close()

	interceptIP := net.ParseIP("192.0.2.10").To4()
	client := net.ParseIP("203.0.113.7").To4()
	target := net.ParseIP("9.9.9.9").To4()
	if err := configureMaps(coll, Config{
		Interface:     "lo",
		InterceptIP:   interceptIP,
		InterceptPort: 15001,
		ICMPMode:      "tunnel",
		LocalIPs:      []net.IP{net.ParseIP("127.0.0.1")},
	}, interceptIP); err != nil {
		t.Fatal(err)
	}

	ingress := coll.Programs[progIngress]
	ret, _, err := ingress.Test(buildICMPPacket(client, target))
	if err != nil {
		t.Fatal(err)
	}
	if ret != 2 {
		t.Fatalf("ret = %d, want TC_ACT_SHOT", ret)
	}

	rb, err := ringbuf.NewReader(coll.Maps[mapICMPEvents])
	if err != nil {
		t.Fatal(err)
	}
	defer rb.Close()
	rb.SetDeadline(time.Now().Add(2 * time.Second))
	record, err := rb.Read()
	if err != nil {
		t.Fatalf("read ICMP event: %v", err)
	}
	got := parseICMPEvent(record.RawSample)
	if got == nil {
		t.Fatal("no event parsed")
	}
	if !got.SourceIP.Equal(client) || !got.DestinationIP.Equal(target) {
		t.Fatalf("event = %v -> %v", got.SourceIP, got.DestinationIP)
	}
	if len(got.Data) < 21 || got.Data[9] != 1 || got.Data[20] != 8 {
		t.Fatalf("payload is not an ICMP echo request: %v", got.Data[:min(len(got.Data), 24)])
	}

	// ICMP addressed to the host is never captured.
	ret, _, err = ingress.Test(buildICMPPacket(client, interceptIP))
	if err != nil || ret != 0 {
		t.Fatalf("local ICMP: ret=%d err=%v, want TC_ACT_OK", ret, err)
	}
}

func buildGREPacket(srcIP, dstIP net.IP) []byte {
	const ipLen, greLen = 20, 4
	pkt := make([]byte, 14+ipLen+greLen)
	binary.BigEndian.PutUint16(pkt[12:14], 0x0800)
	ip := pkt[14 : 14+ipLen]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:4], ipLen+greLen)
	ip[8] = 64
	ip[9] = 47 // GRE
	copy(ip[12:16], srcIP.To4())
	copy(ip[16:20], dstIP.To4())
	binary.BigEndian.PutUint16(ip[10:12], checksum(ip))
	return pkt
}
