package socks

import (
	"testing"
	"time"

	"socksgate/internal/sniff"
)

func TestLiveConfig(t *testing.T) {
	l := NewLiveConfig(nil, 0)
	if l.Sniff() != nil || l.IdleTimeout() != 0 {
		t.Fatalf("unexpected initial state: %v %v", l.Sniff(), l.IdleTimeout())
	}
	opts := &sniff.Options{Timeout: time.Second, MaxBytes: 512}
	l.SetSniff(opts)
	l.SetIdleTimeout(5 * time.Second)
	if l.Sniff() != opts {
		t.Fatal("sniff options not replaced")
	}
	if l.IdleTimeout() != 5*time.Second {
		t.Fatalf("idle = %v", l.IdleTimeout())
	}
	l.SetSniff(nil)
	if l.Sniff() != nil {
		t.Fatal("sniff options not cleared")
	}
}
