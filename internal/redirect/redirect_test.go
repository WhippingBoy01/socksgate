package redirect

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"

	"github.com/cilium/ebpf"
)

// TestObjectSpec parses the embedded eBPF object without touching the kernel.
// It guards against accidental breakage of the ELF, map definitions or section
// names (for example after editing tc_redirect.c).
func TestObjectSpec(t *testing.T) {
	spec, err := ebpf.LoadCollectionSpecFromReader(bytes.NewReader(objectELF))
	if err != nil {
		t.Fatalf("parse embedded object: %v", err)
	}

	for _, name := range []string{progIngress, progEgress} {
		prog := spec.Programs[name]
		if prog == nil {
			t.Fatalf("program %q missing", name)
		}
		if prog.Type != ebpf.SchedCLS {
			t.Errorf("program %q has type %s, want SchedCLS", name, prog.Type)
		}
	}

	for _, name := range []string{mapFlow, mapConfig, mapLocalIP, mapUDPBlock, mapStats} {
		if spec.Maps[name] == nil {
			t.Errorf("map %q missing", name)
		}
	}

	flow := spec.Maps[mapFlow]
	if flow == nil {
		return
	}
	if flow.Type != ebpf.LRUHash {
		t.Errorf("flow_map type = %s, want LRUHash", flow.Type)
	}
	if flow.KeySize != 8 {
		t.Errorf("flow_map key size = %d, want 8", flow.KeySize)
	}
	if flow.ValueSize != flowValueSize {
		t.Errorf("flow_map value size = %d, want %d", flow.ValueSize, flowValueSize)
	}
}

func dnsQuery(name string) []byte {
	msg := []byte{0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(name, ".") {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	return append(msg, 0, 0, 1, 0, 1)
}

func TestDNSQuestionName(t *testing.T) {
	msg := dnsQuery("example.com")
	if got := dnsQuestionName(msg); got != "example.com" {
		t.Fatalf("name = %q", got)
	}
	if got := dnsQuestionName(nil); got != "" {
		t.Fatalf("nil name = %q", got)
	}
	if got := dnsQuestionName(msg[:16]); got != "" {
		t.Fatalf("truncated name = %q", got)
	}
	bad := append([]byte(nil), msg...)
	bad[12] = 0xc0
	if got := dnsQuestionName(bad); got != "" {
		t.Fatalf("compressed name = %q", got)
	}
}

func TestParseUDPEvent(t *testing.T) {
	raw := make([]byte, udpEventSize)
	binary.NativeEndian.PutUint64(raw[0:8], 1234)
	copy(raw[8:12], []byte{192, 0, 2, 1})
	copy(raw[12:16], []byte{8, 8, 8, 8})
	binary.BigEndian.PutUint16(raw[16:18], 5555)
	binary.BigEndian.PutUint16(raw[18:20], 53)
	binary.BigEndian.PutUint16(raw[20:22], 60)
	raw[22] = 1
	copy(raw[24:], dnsQuery("example.com"))

	ev, ts := parsePacketEvent(raw)
	if ev == nil {
		t.Fatal("no event parsed")
	}
	if ts != 1234 {
		t.Errorf("ts = %d", ts)
	}
	if ev.SourcePort != 5555 || ev.DestinationPort != 53 || ev.Bytes != 60 {
		t.Errorf("ports/bytes = %+v", ev)
	}
	if ev.Action != "passed" {
		t.Errorf("action = %q", ev.Action)
	}
	if ev.Domain != "example.com" {
		t.Errorf("domain = %q", ev.Domain)
	}
	if !ev.SourceIP.Equal([]byte{192, 0, 2, 1}) || !ev.DestinationIP.Equal([]byte{8, 8, 8, 8}) {
		t.Errorf("ips = %v -> %v", ev.SourceIP, ev.DestinationIP)
	}
}

func TestProtoName(t *testing.T) {
	for n, want := range map[uint8]string{1: "icmp", 17: "udp", 47: "gre", 132: "sctp", 99: "ip 99"} {
		if got := protoName(n); got != want {
			t.Errorf("protoName(%d) = %q, want %q", n, got, want)
		}
	}
}
