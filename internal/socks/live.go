package socks

import (
	"sync/atomic"
	"time"

	"socksgate/internal/sniff"
)

// LiveConfig holds settings that can change without restarting the process.
// It is shared between the listener and the configuration runtime.
type LiveConfig struct {
	sniff atomic.Pointer[sniff.Options]
	idle  atomic.Int64
}

// NewLiveConfig creates a live configuration.
func NewLiveConfig(sniffOpts *sniff.Options, idleTimeout time.Duration) *LiveConfig {
	l := &LiveConfig{}
	l.sniff.Store(sniffOpts)
	l.idle.Store(int64(idleTimeout))
	return l
}

// Sniff returns the current sniffing options (nil disables sniffing).
func (l *LiveConfig) Sniff() *sniff.Options { return l.sniff.Load() }

// SetSniff replaces the sniffing options.
func (l *LiveConfig) SetSniff(opts *sniff.Options) { l.sniff.Store(opts) }

// IdleTimeout returns the current idle timeout.
func (l *LiveConfig) IdleTimeout() time.Duration { return time.Duration(l.idle.Load()) }

// SetIdleTimeout replaces the idle timeout.
func (l *LiveConfig) SetIdleTimeout(d time.Duration) { l.idle.Store(int64(d)) }
