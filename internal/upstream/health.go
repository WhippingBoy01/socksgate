package upstream

import (
	"context"
	"fmt"
	"log/slog"
	"math/rand/v2" // nosemgrep: go.lang.security.audit.crypto.math_random.math-random-used -- jitter and load balancing, not security
	"time"
)

// StartHealthChecks launches one probe loop per endpoint with health checking
// enabled. The loops stop when ctx is cancelled.
func (p *Pool) StartHealthChecks(ctx context.Context, log *slog.Logger) {
	for _, ep := range p.endpoints {
		if !ep.Health.Enabled {
			continue
		}
		go p.healthLoop(ctx, ep, log)
	}
}

func jitter(d time.Duration) time.Duration {
	if d <= 0 {
		return time.Second
	}
	delta := int64(d) / 10
	if delta <= 0 {
		return d
	}
	return d + time.Duration(rand.Int64N(2*delta)-delta)
}

func (p *Pool) healthLoop(ctx context.Context, ep *Endpoint, log *slog.Logger) {
	timer := time.NewTimer(jitter(ep.Health.Interval))
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			p.checkOnce(ctx, ep, log)
			timer.Reset(jitter(ep.Health.Interval))
		}
	}
}

func (p *Pool) checkOnce(ctx context.Context, ep *Endpoint, log *slog.Logger) {
	probeCtx, cancel := context.WithTimeout(ctx, ep.Health.Timeout)
	defer cancel()

	start := time.Now()
	err := ep.Probe(probeCtx, ep.Health.Timeout)
	elapsed := time.Since(start)

	changed, healthy := ep.recordCheck(err == nil, elapsed, err, ep.Health)
	if changed {
		attrs := []any{
			"upstream", ep.Name,
			"server", ep.Server,
			"healthy", healthy,
			"latency", elapsed.Round(time.Millisecond),
		}
		if err != nil {
			attrs = append(attrs, "error", err.Error())
		}
		log.Info("upstream health changed", attrs...)
	}
	if err != nil && log.Enabled(ctx, slog.LevelDebug) {
		log.Debug("upstream health probe failed", "upstream", ep.Name, "error", err)
	}
}

// Probe performs one health check according to the endpoint's configuration.
func (e *Endpoint) Probe(ctx context.Context, timeout time.Duration) error {
	if e.Kind == KindWireGuard {
		if e.Health.Target == "" {
			return fmt.Errorf("health target is required for wireguard probes")
		}
		host, port, err := splitHostPort(e.Health.Target)
		if err != nil {
			return fmt.Errorf("invalid health target %q: %w", e.Health.Target, err)
		}
		conn, err := e.DialContext(ctx, host, port, timeout)
		if err != nil {
			return err
		}
		return conn.Close()
	}

	switch e.Health.Probe {
	case "tcp":
		conn, err := e.dialServer(ctx, timeout)
		if err != nil {
			return err
		}
		return conn.Close()

	case "socks5":
		conn, err := e.Handshake(ctx, timeout)
		if err != nil {
			return err
		}
		return conn.Close()

	case "connect":
		if e.Health.Target == "" {
			return fmt.Errorf("health target is required for the connect probe")
		}
		host, port, err := splitHostPort(e.Health.Target)
		if err != nil {
			return fmt.Errorf("invalid health target %q: %w", e.Health.Target, err)
		}
		conn, err := e.DialContext(ctx, host, port, timeout)
		if err != nil {
			return err
		}
		return conn.Close()

	default:
		return fmt.Errorf("unknown health probe %q", e.Health.Probe)
	}
}
