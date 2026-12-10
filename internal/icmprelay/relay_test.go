package icmprelay

import (
	"encoding/binary"
	"net"
	"testing"
)

func TestChecksum(t *testing.T) {
	hdr := buildIPv4(net.ParseIP("10.0.0.1"), net.ParseIP("8.8.8.8"), []byte{1, 2, 3})
	if got := checksum(hdr[:20]); got != 0 {
		t.Fatalf("checksum of a valid header = %#x, want 0", got)
	}
}

func TestBuildICMP(t *testing.T) {
	msg := buildICMP(8, 0x1234, 7, []byte("abc"))
	if len(msg) != 11 {
		t.Fatalf("len = %d", len(msg))
	}
	if binary.BigEndian.Uint16(msg[4:6]) != 0x1234 || binary.BigEndian.Uint16(msg[6:8]) != 7 {
		t.Fatalf("id/seq = %x/%x", msg[4:6], msg[6:8])
	}
	if got := checksum(msg); got != 0 {
		t.Fatalf("checksum of a valid message = %#x, want 0", got)
	}
}

func TestBuildIPv4(t *testing.T) {
	src := net.ParseIP("10.0.0.1")
	dst := net.ParseIP("8.8.8.8")
	pkt := buildIPv4(src, dst, []byte{0xde, 0xad})
	if len(pkt) != 22 {
		t.Fatalf("len = %d", len(pkt))
	}
	if pkt[0] != 0x45 || pkt[9] != 1 {
		t.Fatalf("header = %v", pkt[:20])
	}
	if !net.IP(pkt[12:16]).Equal(src) || !net.IP(pkt[16:20]).Equal(dst) {
		t.Fatalf("addresses = %v -> %v", pkt[12:16], pkt[16:20])
	}
	if got := checksum(pkt[:20]); got != 0 {
		t.Fatalf("checksum = %#x, want 0", got)
	}
}

func TestAllocateUniqueIDs(t *testing.T) {
	r := &Relay{states: make(map[uint16]*state)}
	client := net.ParseIP("192.0.2.5")
	target := net.ParseIP("9.9.9.9")
	a := r.allocate(client, target, 1)
	b := r.allocate(client, target, 1)
	if a == b {
		t.Fatalf("same id allocated twice: %d", a)
	}
	if r.states[a] == nil || r.states[b] == nil {
		t.Fatal("state missing")
	}
	r.release(a)
	if r.states[a] != nil {
		t.Fatal("state not released")
	}
}
