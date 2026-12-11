package upstream

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
)

// Switcher is a Dialer whose backing Pool can be replaced at runtime (for
// example when the upstream configuration is edited through the API).
// In-flight connections keep using the pool they started with.
type Switcher struct {
	cur atomic.Pointer[Pool]
}

// NewSwitcher returns a Switcher using pool as its initial value.
func NewSwitcher(pool *Pool) *Switcher {
	s := &Switcher{}
	s.cur.Store(pool)
	return s
}

// Swap replaces the current pool.
func (s *Switcher) Swap(pool *Pool) { s.cur.Store(pool) }

// Pool returns the current pool.
func (s *Switcher) Pool() *Pool { return s.cur.Load() }

// RouteGroups returns the routing groups of the current pool.
func (s *Switcher) RouteGroups() []string {
	if pool := s.cur.Load(); pool != nil {
		return pool.RouteGroups()
	}
	return nil
}

// WireGuardInterfaces returns the interfaces of the current pool.
func (s *Switcher) WireGuardInterfaces() []string {
	if pool := s.cur.Load(); pool != nil {
		return pool.WireGuardInterfaces()
	}
	return nil
}

// UpstreamGroup returns the routing group of an upstream in the current pool.
func (s *Switcher) UpstreamGroup(name string) string {
	if pool := s.cur.Load(); pool != nil {
		return pool.UpstreamGroup(name)
	}
	return ""
}

// RecordDestination attributes a target host to an upstream in the current pool.
func (s *Switcher) RecordDestination(upstreamName, host string) {
	if pool := s.cur.Load(); pool != nil {
		pool.RecordDestination(upstreamName, host)
	}
}

// RecordBytes attributes relayed bytes to an upstream in the current pool.
func (s *Switcher) RecordBytes(upstreamName string, up, down int64) {
	if pool := s.cur.Load(); pool != nil {
		pool.RecordBytes(upstreamName, up, down)
	}
}

// DialNamed connects through one specific upstream in the current pool.
func (s *Switcher) DialNamed(ctx context.Context, name, host string, port uint16) (net.Conn, error) {
	pool := s.cur.Load()
	if pool == nil {
		return nil, errors.New("no upstream pool configured")
	}
	return pool.DialNamed(ctx, name, host, port)
}

// DialContext implements the dialer used by the proxy listener.
func (s *Switcher) DialContext(ctx context.Context, host string, port uint16, originalIP, clientIP net.IP, dscp uint8) (net.Conn, string, error) {
	pool := s.cur.Load()
	if pool == nil {
		return nil, "", errors.New("no upstream pool configured")
	}
	return pool.DialContext(ctx, host, port, originalIP, clientIP, dscp)
}
