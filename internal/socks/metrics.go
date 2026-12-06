package socks

import "sync/atomic"

// Metrics holds connection counters shared by the intercept listener.
// All fields are safe for concurrent use.
type Metrics struct {
	Accepted             atomic.Uint64
	Active               atomic.Int64
	UpstreamFailures     atomic.Uint64
	Rejected             atomic.Uint64
	ClientToUpstreamByte atomic.Uint64
	UpstreamToClientByte atomic.Uint64
}

// NewMetrics returns an empty metrics set.
func NewMetrics() *Metrics { return &Metrics{} }

// Snapshot is a plain copy of Metrics for JSON output.
type Snapshot struct {
	Accepted             uint64 `json:"accepted"`
	Active               int64  `json:"active"`
	UpstreamFailures     uint64 `json:"upstream_failures"`
	Rejected             uint64 `json:"rejected"`
	ClientToUpstreamByte uint64 `json:"client_to_upstream_bytes"`
	UpstreamToClientByte uint64 `json:"upstream_to_client_bytes"`
}

// Snapshot copies the current counter values.
func (m *Metrics) Snapshot() Snapshot {
	return Snapshot{
		Accepted:             m.Accepted.Load(),
		Active:               m.Active.Load(),
		UpstreamFailures:     m.UpstreamFailures.Load(),
		Rejected:             m.Rejected.Load(),
		ClientToUpstreamByte: m.ClientToUpstreamByte.Load(),
		UpstreamToClientByte: m.UpstreamToClientByte.Load(),
	}
}
