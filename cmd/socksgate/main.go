// Command socksgate is a fast transparent SOCKS5 gateway.
//
// TCP flows arriving at the machine are intercepted with eBPF (TCX) and
// forwarded through a pool of upstream SOCKS5 proxies and/or WireGuard
// interfaces, without iptables, nftables or policy routing.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"socksgate/internal/admin"
	"socksgate/internal/config"
	"socksgate/internal/gateway"
	"socksgate/internal/icmprelay"
	"socksgate/internal/redirect"
	"socksgate/internal/resources"
	"socksgate/internal/sniff"
	"socksgate/internal/socks"
	wgmanager "socksgate/internal/wireguard"
)

// version is overridden at release time with -X main.version=...
var version = "0.7.0"

func main() { os.Exit(run()) }

func run() int {
	var (
		configPath  = flag.String("config", "config.yaml", "path to the YAML configuration")
		check       = flag.Bool("check", false, "validate the configuration and exit")
		showVersion = flag.Bool("version", false, "print the version and exit")
	)
	flag.Parse()

	if *showVersion {
		fmt.Println("socksgate", version)
		return 0
	}

	data, err := os.ReadFile(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read config: %v\n", err)
		return 1
	}
	cfg, err := config.Load(data)
	if err != nil {
		fmt.Fprintf(os.Stderr, "configuration error: %v\n", err)
		return 1
	}
	if *check {
		fmt.Println("configuration OK")
		return 0
	}

	res := resources.Apply()
	logger := newLogger(cfg.LogLevel)
	slog.SetDefault(logger)
	logger.Info("resources detected", res.Attrs()...)

	if st, err := os.Stat(*configPath); err == nil && st.Mode().Perm()&0o077 != 0 {
		logger.Warn("config file is readable by other users and may contain upstream credentials",
			"path", *configPath, "mode", fmt.Sprintf("%04o", st.Mode().Perm()))
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	started := time.Now()

	// Interfaces listed under `wireguard:` are owned by this process and are
	// removed again on shutdown.
	wgTunnels, err := wgmanager.Setup(cfg, logger)
	if err != nil {
		logger.Error("wireguard setup", "error", err)
		return 1
	}
	defer wgTunnels.Close()

	localIPs, err := gateway.LocalIPv4s()
	if err != nil {
		logger.Error("list local addresses", "error", err)
		return 1
	}

	iface, err := gateway.DetectInterface()
	if err != nil {
		logger.Error("detect ethernet interface", "error", err)
		return 1
	}
	interceptIP := gateway.FirstIPv4(iface)
	if interceptIP == nil {
		logger.Error("interface has no IPv4 address", "interface", iface.Name)
		return 1
	}

	// Reserve an internal port for the intercept listener. It is bound to the
	// detected local address and is not a public service.
	ln, err := net.Listen("tcp", net.JoinHostPort(interceptIP.String(), "0"))
	if err != nil {
		logger.Error("listen intercept", "ip", interceptIP, "error", err)
		return 1
	}
	defer ln.Close()
	interceptAddr := ln.Addr().String()
	interceptPort := uint16(ln.Addr().(*net.TCPAddr).Port)
	logger.Info("intercept interface detected", "interface", iface.Name, "ip", interceptIP, "port", interceptPort)

	redirector, err := redirect.Attach(redirect.Config{
		Interface:     iface.Name,
		InterceptIP:   interceptIP,
		InterceptPort: interceptPort,
		MaxFlows:      res.FlowEntries(),
		BlockUDPPorts: cfg.BlockUDPPorts,
		TunnelICMP:    cfg.TunnelICMP,
		LocalIPs:      localIPs,
	})
	if err != nil {
		logger.Error("attach eBPF redirect", "error", err, "hint", "needs CAP_BPF+CAP_NET_ADMIN (root) and kernel >= 6.6")
		return 1
	}
	defer redirector.Close()
	logger.Info("eBPF redirect attached", "interface", iface.Name, "intercept", interceptAddr, "max_flows", res.FlowEntries(), "block_udp_ports", cfg.BlockUDPPorts)

	metrics := socks.NewMetrics()
	runtime, err := gateway.New(ctx, gateway.Options{
		ConfigPath:    *configPath,
		Config:        cfg,
		Logger:        logger,
		Metrics:       metrics,
		Redirector:    redirector,
		Interface:     iface.Name,
		InterceptAddr: interceptAddr,
		LocalIPs:      localIPs,
		Resources:     res,
		Version:       version,
		Started:       started,
	})
	if err != nil {
		logger.Error("initialise gateway", "error", err)
		return 1
	}

	startDebugDump(ctx, redirector, logger)

	if cfg.TunnelICMP {
		relay, err := icmprelay.New(logger, runtime.Switcher().WireGuardInterfaces)
		if err != nil {
			logger.Error("start ICMP relay", "error", err)
			return 1
		}
		defer relay.Close()
		go relay.Run(ctx, redirector.ICMPPackets())
		logger.Info("ICMP tunneling enabled", "note", "echo requests are sent through WireGuard")
	}

	var sniffOpts *sniff.Options
	if cfg.Sniff.Enabled {
		sniffOpts = &sniff.Options{Timeout: cfg.Sniff.Timeout.Std(), MaxBytes: cfg.Sniff.MaxBytes}
	}
	srv := socks.New(socks.Config{
		Dialer:         runtime.Switcher(),
		Resolver:       redirector,
		IdleTimeout:    cfg.Relay.IdleTimeout.Std(),
		MaxConnections: res.MaxConnections,
		Sniff:          sniffOpts,
		Logger:         logger,
		Metrics:        metrics,
	})

	var wg sync.WaitGroup
	errCh := make(chan error, 2)
	runServer := func(name string, serve func() error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := serve(); err != nil {
				errCh <- fmt.Errorf("%s: %w", name, err)
			}
		}()
	}

	runServer("intercept listener", func() error { return srv.Serve(ctx, ln) })

	if cfg.Admin.Listen != "" {
		adminLn, err := net.Listen("tcp", cfg.Admin.Listen)
		if err != nil {
			logger.Error("listen admin", "addr", cfg.Admin.Listen, "error", err)
			return 1
		}
		if host, _, _ := net.SplitHostPort(cfg.Admin.Listen); cfg.Admin.Token == "" && !isLoopbackHost(host) {
			logger.Error("refusing to expose the admin API without a token",
				"addr", cfg.Admin.Listen, "hint", "bind to 127.0.0.1 or set admin.token")
			return 1
		}
		adminHost, _, _ := net.SplitHostPort(cfg.Admin.Listen)
		useTLS := cfg.Admin.TLSEnabled(adminHost)
		adm := admin.New(admin.Deps{
			Runtime:       runtime,
			Token:         cfg.Admin.Token,
			ReadonlyToken: cfg.Admin.ReadonlyToken,
			GUI:           cfg.Admin.GUIEnabled(),
			TLSCert:       cfg.Admin.TLSCert,
			TLSKey:        cfg.Admin.TLSKey,
			SelfSigned:    useTLS && cfg.Admin.TLSCert == "",
			SelfSignedDir: func() string {
				if useTLS && cfg.Admin.TLSCert == "" {
					return filepath.Dir(*configPath)
				}
				return ""
			}(),
		})
		runServer("admin listener", func() error { return adm.Serve(ctx, adminLn) })
		logger.Info("admin listener ready", "addr", adminLn.Addr().String(), "gui", cfg.Admin.GUIEnabled(), "tls", useTLS, "self_signed", useTLS && cfg.Admin.TLSCert == "")
	}

	select {
	case <-ctx.Done():
		logger.Info("signal received, shutting down")
	case err := <-errCh:
		logger.Error("server failed", "error", err)
		stop()
	}

	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		logger.Warn("shutdown timed out; exiting")
	}
	return 0
}

func newLogger(level string) *slog.Logger {
	var l slog.Level
	switch level {
	case "debug":
		l = slog.LevelDebug
	case "warn":
		l = slog.LevelWarn
	case "error":
		l = slog.LevelError
	default:
		l = slog.LevelInfo
	}
	return slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: l}))
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// startDebugDump logs eBPF counters and active flows on SIGUSR1. With
// log_level debug it also lists individual flows.
func startDebugDump(ctx context.Context, r *redirect.Redirector, logger *slog.Logger) {
	ch := make(chan os.Signal, 1)
	signal.Notify(ch, syscall.SIGUSR1)
	go func() {
		defer signal.Stop(ch)
		for {
			select {
			case <-ctx.Done():
				return
			case <-ch:
				dumpDebug(r, logger)
			}
		}
	}()
}

func dumpDebug(r *redirect.Redirector, logger *slog.Logger) {
	if st, err := r.Stats(); err != nil {
		logger.Warn("eBPF stats unavailable", "error", err)
	} else {
		logger.Info("eBPF stats",
			"ingress_packets", st.IngressPackets,
			"redirected_packets", st.RedirectedPackets,
			"egress_packets", st.EgressPackets,
			"new_flows", st.NewFlows,
			"udp_dropped", st.UDPDropped)
	}

	flows, truncated, err := r.Flows(256, redirect.FlowFilter{})
	if err != nil {
		logger.Warn("flow dump unavailable", "error", err)
		return
	}
	logger.Info("active redirect flows", "count", len(flows), "truncated", truncated)
	for _, f := range flows {
		logger.Debug("flow",
			"client", net.JoinHostPort(f.ClientIP.String(), strconv.Itoa(int(f.ClientPort))),
			"destination", net.JoinHostPort(f.DestinationIP.String(), strconv.Itoa(int(f.DestinationPort))),
			"upstream", f.Upstream,
			"dscp", f.DSCP,
			"age", time.Duration(f.AgeSeconds*float64(time.Second)).Round(time.Second))
	}
}
