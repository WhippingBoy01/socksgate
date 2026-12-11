// Package socks implements the transparent intercept listener.
package socks

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"strconv"
	"sync"
	"time"

	"socksgate/internal/sniff"
)

// Dialer opens a connection to a target through the upstream chain.
type Dialer interface {
	// originalIP is the destination from the intercepted packet, clientIP is
	// the peer that sent it and dscp is its IPv4 DSCP. Upstreams that resolve
	// names remotely use host; local tunnels use originalIP; sticky selection
	// uses clientIP; routing may use dscp.
	DialContext(ctx context.Context, host string, port uint16, originalIP, clientIP net.IP, dscp uint8) (net.Conn, string, error)
}

// DestinationResolver maps an intercepted connection back to its original
// destination.
type DestinationResolver interface {
	OriginalDestination(peer net.Addr) (net.TCPAddr, uint8, bool)
}

// ByteRecorder is optionally implemented by a Dialer to attribute relayed
// bytes to the upstream that carried them.
type ByteRecorder interface {
	RecordBytes(upstream string, up, down int64)
}

// DestinationRecorder is optionally implemented by a Dialer to aggregate the
// targets used through each upstream.
type DestinationRecorder interface {
	RecordDestination(upstream, host string)
}

// FlowAnnotator is optionally implemented by a DestinationResolver to record
// which upstream, host name and routing group were used for a flow.
type FlowAnnotator interface {
	AnnotateFlow(peer net.Addr, upstream, domain, group string) error
}

// UpstreamGrouper is optionally implemented by a Dialer to report the routing
// group of the chosen upstream.
type UpstreamGrouper interface {
	UpstreamGroup(upstream string) string
}

// Config configures a Server.
type Config struct {
	Dialer      Dialer
	Resolver    DestinationResolver
	IdleTimeout time.Duration
	// MaxConnections caps concurrent proxied connections (0 = unlimited).
	MaxConnections int
	// Sniff, when non-nil, recovers the host name (TLS SNI / HTTP Host) and
	// passes it to the upstream SOCKS5 server.
	Sniff *sniff.Options
	// Live overrides Sniff and IdleTimeout when set, so both can change at
	// runtime.
	Live    *LiveConfig
	Logger  *slog.Logger
	Metrics *Metrics
}

// Server accepts intercepted connections and proxies them upstream.
type Server struct {
	cfg Config

	mu    sync.Mutex
	conns map[net.Conn]struct{}
	wg    sync.WaitGroup
	sem   chan struct{}
}

// New creates a server. Metrics and logger default to fresh values.
func New(cfg Config) *Server {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Metrics == nil {
		cfg.Metrics = NewMetrics()
	}
	s := &Server{cfg: cfg, conns: make(map[net.Conn]struct{})}
	if cfg.MaxConnections > 0 {
		s.sem = make(chan struct{}, cfg.MaxConnections)
	}
	return s
}

// Serve accepts connections until ctx is cancelled or the listener fails.
// Active connections are closed on shutdown and Serve waits for them.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				s.closeAll()
				s.wg.Wait()
				return nil
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				s.closeAll()
				s.wg.Wait()
				return nil
			}
			return err
		}

		if s.sem != nil {
			select {
			case s.sem <- struct{}{}:
			default:
				s.cfg.Metrics.Rejected.Add(1)
				s.cfg.Logger.Warn("connection limit reached; rejecting", "client", conn.RemoteAddr(), "limit", s.cfg.MaxConnections)
				conn.Close()
				continue
			}
		}
		s.cfg.Metrics.Accepted.Add(1)
		s.cfg.Metrics.Active.Add(1)
		s.track(conn)
		s.wg.Add(1)
		go func() {
			defer func() {
				if s.sem != nil {
					<-s.sem
				}
			}()
			s.handle(ctx, conn)
		}()
	}
}

func (s *Server) track(c net.Conn) {
	s.mu.Lock()
	s.conns[c] = struct{}{}
	s.mu.Unlock()
}

func (s *Server) untrack(c net.Conn) {
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
	s.cfg.Metrics.Active.Add(-1)
}

func (s *Server) closeAll() {
	s.mu.Lock()
	conns := make([]net.Conn, 0, len(s.conns))
	for c := range s.conns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	for _, c := range conns {
		c.Close()
	}
}

func (s *Server) handle(ctx context.Context, client net.Conn) {
	defer s.wg.Done()
	defer s.untrack(client)
	defer client.Close()

	if s.cfg.Resolver == nil {
		s.cfg.Logger.Error("intercept listener without a destination resolver")
		return
	}
	dst, dscp, ok := s.cfg.Resolver.OriginalDestination(client.RemoteAddr())
	if !ok {
		s.cfg.Logger.Debug("no original destination for intercepted connection", "client", client.RemoteAddr())
		return
	}

	host := dst.IP.String()
	port := uint16(dst.Port)
	sniffOpts := s.cfg.Sniff
	idleTimeout := s.cfg.IdleTimeout
	if s.cfg.Live != nil {
		sniffOpts = s.cfg.Live.Sniff()
		idleTimeout = s.cfg.Live.IdleTimeout()
	}
	var buffered []byte
	var sniffedHost string
	if sniffOpts != nil {
		res := sniff.Read(client, *sniffOpts)
		buffered = res.Buffered
		sniffedHost = res.Host
		if sniffedHost != "" {
			host = sniffedHost
		}
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	s.cfg.Logger.Debug("intercepted connection",
		"client", client.RemoteAddr(),
		"destination", dst.String(),
		"target", target,
		"dscp", dscp)

	var clientIP net.IP
	if tcp, ok := client.RemoteAddr().(*net.TCPAddr); ok {
		clientIP = tcp.IP
	}
	upstreamConn, upstreamName, err := s.cfg.Dialer.DialContext(ctx, host, port, dst.IP, clientIP, dscp)
	if err != nil {
		s.cfg.Metrics.UpstreamFailures.Add(1)
		s.cfg.Logger.Warn("upstream dial failed", "target", target, "error", err)
		return
	}
	defer upstreamConn.Close()

	if recorder, ok := s.cfg.Dialer.(DestinationRecorder); ok {
		recorder.RecordDestination(upstreamName, host)
	}
	group := ""
	if grouper, ok := s.cfg.Dialer.(UpstreamGrouper); ok {
		group = grouper.UpstreamGroup(upstreamName)
	}
	if annotator, ok := s.cfg.Resolver.(FlowAnnotator); ok {
		if err := annotator.AnnotateFlow(client.RemoteAddr(), upstreamName, sniffedHost, group); err != nil {
			s.cfg.Logger.Debug("record flow metadata failed", "error", err)
		}
	}

	// Replay the bytes consumed while sniffing before relaying the rest.
	if len(buffered) > 0 {
		if _, err := upstreamConn.Write(buffered); err != nil {
			s.cfg.Logger.Debug("replay sniffed bytes failed", "error", err)
			return
		}
	}

	start := time.Now()
	up, down := relay(client, upstreamConn, idleTimeout, s.cfg.Metrics)
	if recorder, ok := s.cfg.Dialer.(ByteRecorder); ok {
		recorder.RecordBytes(upstreamName, up, down)
	}
	s.cfg.Logger.Debug("connection closed",
		"client", client.RemoteAddr(),
		"target", target,
		"group", group,
		"upstream", upstreamName,
		"bytes_up", up,
		"bytes_down", down,
		"duration", time.Since(start).Round(time.Millisecond))
}
