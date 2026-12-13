# Changelog

## [0.13.0] - 2026-12-13

### Added
- Debian/Ubuntu package (`make deb`, conffile configuration, postinst user and
  unit setup).
- Container image (scratch-based Dockerfile), docker-compose example and a
  Kubernetes DaemonSet with the required capabilities.
- The release workflow publishes `.deb` packages and the multi-arch container
  image to GHCR.

### Fixed
- `install` rewrites the systemd unit with the configured `BINDIR` instead of
  assuming `/usr/local/bin`.

## [0.12.0] - 2026-12-13

### Added
- Config documents carry a `revision`; a save based on an outdated revision is
  rejected with HTTP 409 instead of overwriting newer changes.
- Automatic `config.yaml.orig` backup before the first save through the API.
- End-to-end integration test (client -> gateway -> SOCKS5 -> target in network
  namespaces) and a CI kernel matrix (Ubuntu 24.04 and latest).
- Rate limiting for the admin API (50 req/s per client, burst 100; health
  endpoints exempt).
- Vendored Swagger UI (served locally, CSP restricted to 'self').
- Scheduled maintenance workflows: daily `govulncheck`, a daily check for new
  Go patch releases (both open an issue) and CodeQL code scanning.
- `AGENTS.md` with repository guidance.

### Changed
- Removing `admin.token` at runtime is refused while the API listens on a
  non-loopback address.

### Fixed
- Documentation drift: a test now requires every YAML setting in README and the
  in-app docs.

## [0.11.0] - 2026-12-12

### Added
- Line numbers in the configuration editor.
- Tooltips on the upstream type icons (WireGuard, SOCKS5, eBPF, ...).
- Flow-style YAML for flat upstream entries.
- The motion toggle now lives in the top bar.

### Changed
- The default `udp_mode` (`drop`) is omitted from the configuration
  document.
- Packets in the journey animation are spaced almost a full traversal apart.
- The "Direct" panel title is capitalised.

### Fixed
- Routing rules and `sticky_ttl` were never passed to the upstream pool, so
  routing did not work in the running binary.
- The line-number gutter overlapped the configuration text.

## [0.10.1] - 2026-12-11

### Added
- `routing[].override` ignores priority tiers within the selected group.
- A motion toggle for browsers whose system asks for reduced motion.

### Changed
- An upstream without `url` or `type` is inferred as `wireguard` (previously
  `socks5`).
- The flows table renders at most 500 rows; the rest stay available through
  the API.

### Fixed
- Addresses of WireGuard interfaces created at runtime were not added to the
  local-IP map, so their return traffic could be intercepted.

## [0.10.0] - 2026-12-11

### Added
- Dropped ICMP packets are listed in the direct view (`icmp · drop`), in
  addition to captured ones (`icmp · tunnel`).
- The direct panel summarizes its events by protocol and action.

### Changed
- The configuration editor fills the remaining viewport height.

### Fixed
- Dropped ICMP triggers the white ICMP explosion instead of the red UDP one.

## [0.9.0] - 2026-12-11

### Added
- Hot configuration updates through the API for `log_level`,
  `block_udp_ports`/`block_all_udp`, `sniff`, `relay.idle_timeout`, admin
  token/read-only token/GUI, `icmp_mode` and `wireguard`. Only
  `admin.listen`/TLS still needs a restart.
- `make install-system`, which creates the service user, enables the unit and
  restarts it (plain `make install` stays DESTDIR-safe for packaging).
- An animation reference in the in-app documentation.
- YAML syntax highlighting, inline error marking and separate Apply/Save
  actions in the configuration editor.
- Equal upstream/direct panels on the Flows page, each with its own filters
  (including protocol, action and port for direct traffic).
- WireGuard tunnels are reconciled at runtime: addresses, MTU, keys, peers and
  policy routes are updated in place.

### Changed
- `tunnel_icmp` is replaced by `icmp_mode: direct|drop|tunnel` (breaking).
- `block_udp_ports`/`block_all_udp` are replaced by
  `udp_mode: drop|direct|[ports]` (breaking). The default is `drop`.
- Default upstream `weight`/`priority` are omitted from the configuration
  document.
- Go 1.27.5 is required for the latest standard-library security fixes.

### Fixed
- Live UDP/ICMP updates failed because `Redirector` did not keep the UDP block
  and datapath configuration map references.
- Packet pulses started while the Overview tab was hidden and blinked at the
  origin; accumulated activity is now animated when returning.
- A duplicate `prevICMP` declaration broke the whole UI script.
- The Flows viewport overflowed on narrow screens after the panel split.

## [0.8.0] - 2026-12-10

### Added
- Optional ICMP tunneling through WireGuard (`tunnel_icmp`, default false):
  echo requests are captured in eBPF, relayed through a healthy tunnel with
  ICMP id remapping, and the reply is returned to the client with the target as
  source.
- Direct packet list on the Flows page with protocol, action and (for DNS) the
  question name. It covers sampled UDP, captured ICMP and sampled other IPv4
  protocols such as GRE, ESP, AH, IGMP, SCTP, OSPF and VRRP.
- Admin HTTPS (TLS 1.2+) with an explicit certificate or an automatically
  generated self-signed certificate, persisted across restarts. `admin.tls`
  defaults to auto (HTTPS on non-loopback addresses).
- Per-upstream top destination in the path view (only the most frequent
  domain/IP is shown).
- Journey animation improvements: a shared ingress/eBPF/intercept rail, full
  journeys from the rail into the selected upstream, blue UDP, purple IPv6 and
  white ICMP packets, a drop explosion at eBPF and a packet colour legend.

### Changed
- `Recent UDP` is renamed to `direct`.
- Upstream addresses are pinned IPv4-first.
- Multi-address dial errors list every address failure, including IPv6.
- Blocked UDP is no longer part of the direct card.
- The direct card sits at the top of the upstream column and branches from
  eBPF rather than the intercept trunk.

### Fixed
- `tunnel_icmp` was not passed to the eBPF datapath.
- A duplicate `prevICMP` declaration broke the whole UI script.
- The self-signed certificate was regenerated on every restart.
- Trunk/stub alignment and antialiasing gaps in the path view.
- "1 hits" / "1 dials" pluralization.

### Security
- The admin API can serve HTTPS; the self-signed private key is written 0600.

## [0.7.0] - 2026-12-10

### Added
- Animated upstream path view: multiple packet pulses scaled by throughput,
  yellow pulses for health probes and a packet colour legend.

### Changed
- `selection` is renamed to `balancing` (breaking): `balancing.strategy`,
  `max_attempts`, `allow_unhealthy`, `sticky_ttl`. Old documents report the
  rename instead of silently ignoring it.
- `allowed_ips` on WireGuard peers is optional and defaults to a full tunnel
  (`0.0.0.0/0`, `::/0`).
- Grouped upstreams are no longer part of the default pool: ungrouped
  upstreams serve unmatched traffic, so only the special upstreams need a
  `group`.

### Fixed
- WireGuard upstreams no longer require `interface`; it defaults to the
  upstream `name`.

### Documentation
- Expanded health-check, relay and balancing references; added a release
  procedure.

## [0.6.1] - 2026-12-09

### Fixed
- Unset optional fields (`health`, `enabled`, admin tokens, empty upstream
  `type`/`url`/`interface`, fallback group, ...) are no longer serialized as
  `null` or empty strings in the configuration document.

## [0.6.0] - 2026-12-09

### Added
- Managed WireGuard tunnels: the `wireguard:` section creates, configures
  (netlink + wgctrl) and deletes interfaces, with the interface name derived
  from the tunnel name and policy-route tables/priorities allocated
  automatically.
- Sampled UDP event log with per-port details and DNS question names
  (`/api/v1/udp-events`, Flows page).
- Optional eBPF UDP blocking (`block_udp_ports`).
- Routing rules by source, destination, sniffed domain, TCP port or DSCP,
  with upstream groups and a fallback group.
- Sticky upstream selection (`selection.strategy: sticky`, `sticky_ttl`).
- Flow filters for routing group and domain; flows show the chosen group.
- Per-upstream dial latency in addition to the health-probe RTT.
- Admin HTTPS (TLS 1.2+) with an explicit certificate or an in-memory
  self-signed fallback; `admin.tls` defaults to auto (HTTPS on non-loopback).
- Concurrent-connection cap derived from memory and `RLIMIT_NOFILE`.
- Hardened systemd unit, release workflow with SBOM and provenance
  attestation, nightly fuzzing, Dependabot and an in-app documentation page
  at `/docs`.

### Changed
- Go 1.27 is required.
- Static builds (`CGO_ENABLED=0`) and no absolute build paths in the eBPF
  object.
- The default health probe target is `9.9.9.9:443`, defined in the
  configuration defaults.
- Unset optional configuration fields are omitted from YAML output.
- WireGuard MTU defaults to 1420 and persistent keepalive to 25 seconds.

### Fixed
- `block_udp_ports` was not passed to the eBPF datapath.
- WireGuard upstreams dial the intercepted destination IP instead of resolving
  sniffed host names locally.

### Security
- Strict validation of sniffed host names.
- JSON content type required for API writes; CSP, HSTS and browser hardening
  headers; Swagger UI pinned with Subresource Integrity.
- The admin API refuses to start without a token on non-loopback addresses.
- A warning is logged when the configuration file is readable by others.
- `golang.org/x/sys` bumped for GO-2026-5024.

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.5.0] - 2026-12-07

### Added
- SOCKS5 upstreams accept an `interface:` field, so the connection to the
  SOCKS5 provider egresses through a WireGuard tunnel. Listing the same proxy
  once per tunnel with `selection.strategy: round_robin` rotates connections
  across the tunnels.

## [0.4.0] - 2026-12-07

### Added
- Read-only monitoring API: `admin.readonly_token` grants access to
  `/api/v1/status`, `/api/v1/upstreams`, `/api/v1/flows`, the new
  `/api/v1/monitor` snapshot and `/metrics`, but never to the configuration
  endpoints.
- `/api/v1/monitor` returns a compact, stable payload for monitoring systems
  (readiness, upstream health summary, connection, process and eBPF counters).
- Redesigned web UI: accessible tab navigation with keyboard support, a
  responsive dashboard layout, status pills, improved HiDPI charts with area
  fills, light/dark themes that follow the system preference, and a two-step
  confirmation before applying configuration changes.

### Changed
- The GUI uses a system sans-serif stack for prose and tabular numerals for
  metrics; configuration output is clearly marked as valid or invalid.
- Bearer tokens are compared by SHA-256 digest in constant time, so the
  comparison no longer depends on the token length.

### Security
- Added `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy` and
  `Permissions-Policy` response headers.
- The read-only token is redacted from configuration documents like other
  secrets, and `admin.readonly_token` is rejected unless `admin.token` is set.

## [0.3.0] - 2026-12-06

### Added
- Managed WireGuard tunnels (`wireguard:` section): socksgate creates,
  configures and deletes interfaces via netlink/wgctrl, with optional
  per-interface policy routes and API secret redaction.
- Routing rules that select upstream groups by client (src), destination
  (dst), sniffed domain, TCP port or DSCP value, with a fallback group.
- Flows show the routing group and can be filtered by it.
- Sticky upstream selection (`selection.strategy: sticky`, `sticky_ttl`).
- Optional eBPF UDP blocking (`block_udp_ports`, e.g. 443 to force QUIC onto
  TCP).
- Concurrent-connection cap derived from memory and `RLIMIT_NOFILE`.
- Hardened systemd unit (`deploy/socksgate.service`) using ambient capabilities.
- Release workflow with checksums, CycloneDX SBOM and build provenance.
- Nightly fuzzing workflow and a permanent `FuzzParse` test.
- Dependabot for Go modules and GitHub Actions (pinned by commit SHA).
- Swagger UI pinned with Subresource Integrity and Content-Security-Policy
  headers for the GUI, docs and API.

### Changed
- Reduced the SNI/Host parser to one allocation per connection.
- The default health probe target is now `9.9.9.9:443`, defined in the
  configuration defaults instead of being hardcoded in the upstream package.
- Raise the soft `RLIMIT_NOFILE` to the hard limit at startup.
- Version can be injected at build time (`-X main.version`).
- Build a static binary (`CGO_ENABLED=0`).
- Strip absolute build paths from the embedded eBPF object.

### Security
- Refuse to expose the admin API without a token on non-loopback addresses.
- Require `Content-Type: application/json` for API writes and add browser
  hardening headers.
- Warn when the configuration file is readable by other users.
- Bump `golang.org/x/sys` to 0.44.0 (GO-2026-5024).
- WireGuard upstreams dial the intercepted destination IP; sniffed host names
  are only sent to SOCKS5 providers. This removes a local DNS lookup (and
  spoofing vector) from the sniff path.
- Strictly validate sniffed host names.

### Fixed
- Clamp the `GOMEMLIMIT` conversion and guard the byte counter conversion
  flagged by gosec.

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
