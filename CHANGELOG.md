# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.2.0] - 2026-12-06

### Added

- eBPF TCX transparent IPv4/TCP interception without netfilter, nftables or
  policy routing.
- Upstream pool mixing SOCKS5 proxies and WireGuard interfaces, with health
  checks, weighted/round-robin/least-latency selection, priority failover and
  retries.
- TLS SNI / HTTP Host recovery so target names can be resolved by the upstream
  SOCKS5 provider (opt-in).
- Optional web UI and REST API with OpenAPI/Swagger documentation, hot
  configuration reload for upstream settings, live CPU/memory/thread/goroutine
  metrics and per-upstream latency/throughput graphs.
- Flow inspection with filters for source, destination, upstream and domain.
- Automatic CPU/memory detection and Go runtime tuning.
- WireGuard multi-tunnel support (for example Mullvad's five devices).
- Startup loop guard that rejects upstreams pointing at the proxy's own
  listener.
