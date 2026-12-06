# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Fuzz test for the TLS SNI / HTTP Host parser.

### Security
- Refuse to expose the admin API without a token on non-loopback addresses.
- Require `Content-Type: application/json` for API writes and add browser
  hardening headers (`nosniff`, `X-Frame-Options`, `Referrer-Policy`).
- Warn when the configuration file is readable by other users.
- Bump `golang.org/x/sys` to 0.44.0 (GO-2026-5024).

### Changed
- Build a static binary (`CGO_ENABLED=0`).
- Strip absolute build paths from the embedded eBPF object.

### Fixed
- Clamp the `GOMEMLIMIT` conversion and guard the byte counter conversion
  flagged by gosec.
- WireGuard upstreams dial the intercepted destination IP; sniffed host names
  are only sent to SOCKS5 providers. This removes a local DNS lookup (and
  spoofing vector) from the sniff path.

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
- WireGuard multi-tunnel support.
- Startup loop guard that rejects upstreams pointing at the proxy's own
  listener.
