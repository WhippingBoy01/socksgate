# socksgate

A fast transparent TCP gateway that steers intercepted traffic through
upstream SOCKS5 proxies and/or WireGuard interfaces, with health checks,
failover and load balancing.

Interception is done entirely with eBPF at the TC layer (TCX): no `iptables`,
no `nftables`, no policy routing and no `ip route` tricks. Clients do not need
to speak SOCKS; they simply route their traffic through the box.

```
 client ──► eth0 ingress TCX ──► local intercept listener ──► upstream pool ──► SOCKS5 provider
                  │                                              │              or WireGuard iface
                  │ flow_map: original destination               │                      │
                  ▼                                              ▼                      ▼
            eth0 egress TCX ◄──────────── reply rewriting ◄── relay ◄────────────── target
```

## What it does

- **eBPF redirect (no netfilter).** On ingress, forwarded TCP packets are
  rewritten so they are delivered to a local listener. The original
  destination is stored in an eBPF LRU map keyed by the client's source
  address/port. On egress, replies from that listener are rewritten back to
  the original destination. IPv4 and TCP checksums are fixed up
  incrementally. The packet is never forwarded, so `ip_forward` is not
  needed.
- **Transparent listener.** Accepts the redirected connections, recovers the
  original destination from the eBPF map and relays them through an upstream.
- **Upstream pool.** Mixes SOCKS5 providers and WireGuard interfaces with
  weights, priorities, health checks, retries and three selection strategies.
- **Optional host-name at the upstream.** With `sniff.enabled`, the SNI /
  `Host` header is recovered from the first bytes and sent to the SOCKS5
  provider, which does the DNS resolution. This is only needed when the
  provider uses the domain for targeting or when you want provider-side DNS;
  normal TLS relaying already carries the client's own SNI. The target name is
  never resolved locally.
- **No SOCKS service exposed.** There is no inbound SOCKS listener. The only
  socket is the internal intercept listener, bound to a local address on an
  automatically chosen port.

## Zero-setup interception

Nothing about the interception is configured. At startup socksgate:

- picks the Ethernet interface carrying the IPv4 default route (falling back
  to the first non-loopback interface with a hardware address and an IPv4
  address),
- uses that interface's first IPv4 address as the intercept address,
- reserves a free local TCP port for the intercept listener,
- sizes the eBPF flow table from available memory.

The only required configuration is one or more upstreams.

## Why there is no loop

Loop avoidance is a core design property:

1. **Ingress never touches local traffic.** Packets whose destination is any
   local IPv4 address (all interface addresses, including the intercept
   address) or the intercept port are passed through untouched. Traffic for
   the host itself is therefore *not* intercepted; it keeps working (SSH,
   management, the proxy's own upstream connections).
2. **Egress only rewrites the intercept listener.** A reply is rewritten only
   when its source is exactly the intercept listener's address and port. The
   proxy's own outbound sockets use ephemeral ports, so they can never be
   rewritten back into the tunnel.
3. **Upstream host names resolve normally and are pinned.** At startup each
   SOCKS5 upstream host name is resolved by the local resolver exactly once,
   checked for self-reference and pinned to those addresses. If that bootstrap
   lookup fails, socksgate refuses to start instead of resolving lazily later.
   The upstream's own address is never looked up through the SOCKS chain again.
4. **Target names are resolved upstream when sniffing is enabled.** With
   `sniff.enabled`, SNI/`Host` is forwarded to SOCKS5 providers instead of
   being resolved locally. WireGuard upstreams keep using the intercepted
   destination IP, so the sniffed (client-controlled) name never triggers a
   local DNS lookup.
5. **Startup loop guard.** An upstream that points at socksgate's own
   listener (for example `socks5://127.0.0.1:1080` while intercepting on the
   same address/port) is rejected with an error.

If an upstream name resolves to several addresses, all of them are pinned and
checked. Dialing races the addresses with a 250 ms stagger (happy-eyeballs
style), so a dead first address cannot consume the whole timeout; the first
successful connection wins. At most 8 addresses are tried per dial.

WireGuard traffic is UDP and is encapsulated to the peer; the TCP sockets
inside the tunnel have the WireGuard interface address as their source, not
the intercept address, so they are not redirected either.

## Requirements

- Linux kernel **6.6+** (TCX).
- Root or `CAP_BPF` + `CAP_NET_ADMIN` for the eBPF redirect.
- `CAP_NET_RAW` for upstreams bound to an interface (`SO_BINDTODEVICE`), i.e.
  WireGuard upstreams and SOCKS5-through-WireGuard.
- Go 1.27+ to build.
- Optional: clang or Zig to recompile the eBPF object (a prebuilt object is
  included).

## Build

```sh
make build            # or: go build -o bin/socksgate ./cmd/socksgate
```

`make` rebuilds the eBPF object when `tc_redirect.c` changes, using `clang`
if available and `zig cc` otherwise. To use a Zig binary outside `PATH`:

```sh
make ZIG=/path/to/zig build
```

Install system-wide (binary, example config and systemd unit):

```sh
sudo make install-system
```

`make install` only copies files (binary, example config, systemd unit) and
honours `PREFIX`, `BINDIR`, `SYSCONFDIR`, `SYSTEMD_UNIT_DIR` and `DESTDIR`, so
it stays safe for packaging. `make install-system` additionally creates the
`socksgate` user, hands it the configuration directory, reloads systemd and
(enables and) restarts the unit. `make uninstall` removes the binary and unit
but keeps the configuration.

Tagged releases (`v*`) are built by `.github/workflows/release.yml` for
linux/amd64 and linux/arm64 with checksums, a CycloneDX SBOM and GitHub build
provenance attestation.

## Runtime dependencies

socksgate is a static Go binary: no libc, and it calls no external programs
(no `ip`, `wg`, `iptables` or `nft`).

- Linux kernel 6.6+ with BPF, TCX and – for managed tunnels – WireGuard.
- `CAP_BPF` + `CAP_NET_ADMIN` (root), plus `CAP_NET_RAW` for
  `SO_BINDTODEVICE` and `CAP_PERFMON` on kernels whose verifier requires it
  for variable-offset packet access.
- `/proc` and `/sys/fs/cgroup` for automatic CPU, memory and interface
  detection (optional; sensible fallbacks are used).
- A YAML configuration file.

Kernel support is probed by loading and attaching the eBPF programs (and by
creating WireGuard links when configured). A version check alone would miss
backports and missing kernel options, so failures are reported with hints
instead.

## Resource tuning

At startup socksgate detects what the machine (or container) actually offers:

- **CPUs**: `runtime.NumCPU()` (respects CPU affinity/cpuset) capped by the
  cgroup v1/v2 CPU quota, rounded up for fractional quotas.
- **Memory**: the smaller of `/proc/meminfo` `MemTotal` and the cgroup memory
  limit (v1 or v2).

It then sets `GOMAXPROCS` to the effective CPU count, `GOMEMLIMIT` to 75% of
the effective memory limit (headroom for eBPF maps and the rest of the
cgroup), and sizes the eBPF flow table from memory (~2% of RAM, clamped to
4-64 MiB). Explicit `GOMAXPROCS` and `GOMEMLIMIT` environment variables are
never overridden. The detected values are logged at startup, and live CPU, RSS, thread,
goroutine and load figures are exposed in the web UI and the API.

The proxy is goroutine-per-connection with no fixed worker pool, so
`GOMAXPROCS` is the thread-count knob; the Go runtime creates extra OS threads
for blocking syscalls as needed.

## Configuration

All of socksgate's own settings live in one YAML file. The file name is
arbitrary (`socks.conf`, `gateway.yaml`, ...); pass it with `-config`.
See [`config.example.yaml`](config.example.yaml). Minimal setup:

```yaml
upstreams:
  - name: residential
    url: socks5://USER:PASSWORD@provider.example.com:1080
    weight: 3
    priority: 0
  - name: wireguard-se
    type: wireguard
    interface: wg0
    priority: 1
    health:
      probe: connect
      target: 9.9.9.9:443
```

Validate without starting anything:

```sh
bin/socksgate -config config.yaml -check
```

### Host-name sniffing

`sniff.enabled` (default `false`) reads the first bytes of an intercepted
connection to recover the TLS SNI or HTTP Host, which is then used for domain
routing and passed to SOCKS5 providers. The `timeout` (100ms) and
`max_bytes` (4096) settings bound the read; the bytes are replayed to the
upstream. WireGuard upstreams keep dialing the original destination IP.

### Upstream fields

| Field | Default | Meaning |
|---|---|---|
| `name` | required | Unique name. It is also the WireGuard interface when `interface` is omitted. |
| `type` | inferred | `socks5` or `wireguard`. Inferred as `socks5` when `url` is set, otherwise `wireguard`. |
| `url` | – | SOCKS5 URL for `socks5`: `socks5://[user:pass@]host:port`. |
| `interface` | `name` for WireGuard | Interface to bind to. For SOCKS5 it optionally sends the connection to the provider through that tunnel. |
| `weight` | 1 | Relative share in `weighted_random`. Higher means more traffic. Ignored by the other strategies. |
| `priority` | 0 | Failover tier within the selected group. **Lower is preferred**; only the lowest tier with a healthy upstream is used. |
| `group` | – | Routing group. Upstreams without a group form the default pool. |
| `health` | global | Per-upstream health-check overrides. |

Priority is scoped to the routing group: a group with a single upstream uses it regardless of its priority. To pin traffic (for example `dr.dk`) to one tunnel, put that upstream in its own group and route the domain to it; `override: true` on the rule also ignores priority tiers within the group.

### Upstream types

| Type        | Fields                    | Transport                                      |
|-------------|---------------------------|------------------------------------------------|
| `socks5`    | `url` (socks5://[user:pass@]host:port), optional `interface` | SOCKS5 CONNECT, domain passed to the provider; the connection to the provider is bound to `interface` when set |
| `wireguard` | `interface` (defaults to `name`) | `SO_BINDTODEVICE` on a WG interface (managed here or externally) |

The web UI shows the configured provider FQDN for SOCKS5 upstreams (plus
`via <interface>` when the connection is bound to a tunnel) and the peer
endpoint for WireGuard upstreams.

WireGuard interfaces are managed outside socksgate (`wg-quick`,
NetworkManager, ...). socksgate deliberately does not create interfaces or
modify routes; it only pins its outgoing sockets to the interface, so the
existing tunnel routing is used.

### Managed WireGuard tunnels

socksgate can create and own the WireGuard interfaces itself instead of
relying on wg-quick:

```yaml
wireguard:
  - name: wg-dk                 # tunnel name; also the interface name by default
    private_key: "<base64 private key>"
    address: ["10.74.230.195/32"]
    peers:
      - public_key: "<base64 public key>"
        endpoint: "relay.example.net:51820"
        # allowed_ips defaults to a full tunnel
    # Optional overrides:
    # interface: wg-dk          # max 15 characters, defaults to name
    # mtu: 1420                 # default
    # route: {table: 51820, rule_priority: 1000}  # auto-allocated by default
```

- Interfaces listed under `wireguard:` are **owned by socksgate**: created if
  missing and deleted again on shutdown. Do not also manage them with
  wg-quick.
- `route` is **enabled by default**. socksgate allocates a table and rule
  priority automatically (starting at 51820/1000), installs a default route in
  that table plus an `oif` rule, so only sockets bound to the interface
  (socksgate's WG upstreams) use the tunnel. Explicit `table`/`rule_priority`
  values override the allocation; `route: {enabled: false}` disables it.
- `mtu` defaults to 1420 and `persistent_keepalive` to 25 seconds (set `0` to
  disable it).
- `address` lists the interface addresses (at least one IPv4), `listen_port`
  sets the local UDP port (0 = kernel chosen) and `private_key` is the
  interface key. Each entry under `peers` has a `public_key`, an `endpoint`
  (`host:port`), optional `allowed_ips` and an optional `preshared_key`.
- IPv6 addresses are skipped (with a warning) if the kernel was booted with
  IPv6 disabled; the proxy itself is IPv4-only.
- If every tunnel is managed here, `wireguard-tools` is not needed – only
  kernel WireGuard support.
- Private and preshared keys are redacted in API responses
  (`__SOCKSGATE_SECRET__`); submitting the placeholder restores the running
  value.
- Changes to the `wireguard` section are reconciled in place, also when made
  through the API: existing tunnels are updated, new ones are created and
  removed ones are deleted.
- Upstreams reference the tunnel by interface name:

```yaml
upstreams:
  - {name: dk, type: wireguard, interface: wg-dk}
```

### Routing by source, destination, domain or port

Upstreams can be placed in groups (`group:`), and `routing` rules select a
group per connection:

```yaml
upstreams:
  - {name: residential, url: 'socks5://USER:PASS@provider:1080', group: youtube}
  - {name: wireguard, type: wireguard, interface: wg0, group: default}

routing:
  - domains: [youtube.com, googlevideo.com]
    group: youtube
  - src: ["192.168.0.0/16"]
    group: default
routing_fallback_group: default
```

Rules are evaluated top to bottom and the first match wins. Within a rule the
fields are ANDed; multiple values in one field are ORed:

- `src` – client address (IP or CIDR)
- `dst` – original destination (IP or CIDR)
- `domains` – sniffed host name, label-suffix match (needs `sniff.enabled`)
- `ports` – destination TCP port
- `dscp` – IPv4 DSCP value (0-63), for example set by a firewall
- `group` – upstream group to use (required)
- `override` – ignore priority tiers within that group

DSCP is read from the SYN packet at TC ingress. If the marking firewall runs
on the same host as socksgate, netfilter runs *after* TC ingress and the
program would see the unmarked packet; mark on the sender or an upstream
firewall instead. A Cisco FTD that marks traffic before it reaches the gateway
works as expected.

Upstreams **without** a group form the default pool. Grouped upstreams are
only used when a rule selects their group (or when no ungrouped upstream
exists at all), so you only need to set `group` on the upstreams that should
serve special traffic.

If the matched group has no usable upstream, `routing_fallback_group` is
tried, then the default pool. Routing happens before health, priority, weight
and sticky selection, so those still apply within the chosen group.

### Multiple WireGuard tunnels

If your provider allows several devices or tunnels per account, each tunnel is
an independent WireGuard interface: give each one its own interface and list
them as separate upstreams.

```yaml
upstreams:
  - {name: wireguard-1, type: wireguard, interface: wg0, weight: 1, priority: 0}
  - {name: wireguard-2, type: wireguard, interface: wg1, weight: 1, priority: 0}
  - {name: wireguard-3, type: wireguard, interface: wg2, weight: 1, priority: 0}
  - {name: wireguard-4, type: wireguard, interface: wg3, weight: 1, priority: 0}
  - {name: wireguard-5, type: wireguard, interface: wg4, weight: 1, priority: 0}
balancing:
  strategy: weighted_random
health:
  probe: connect
  target: 9.9.9.9:443
```

The pool treats the tunnels like any other upstream: per-tunnel health
checks, weighted load balancing, and `priority`-based failover. They can be
mixed with SOCKS5 providers.

**Routing prerequisite.** Each dial is bound to its interface with
`SO_BINDTODEVICE`, so every interface needs a route to the destinations sent
through it. Options:

- one default route per interface in the main table with distinct metrics
  (`default dev wg0 metric 100`, `default dev wg1 metric 101`, ...),
- `wg-quick` with `Table = off` and a separate routing table per interface,
- `wg-quick`'s fwmark rules (this requires the socket to carry the matching
  mark; socksgate does not set `SO_MARK` today).

WireGuard traffic is UDP to the peer endpoint, so it is never intercepted by
the TCX programs. The TCP sockets inside the tunnel use the WireGuard
interface address, not the intercept address, so there is no loop even with
several tunnels.

### SOCKS5 through WireGuard tunnels

A SOCKS5 upstream can be bound to an interface as well: the TCP connection to
the SOCKS5 provider is then sent through that tunnel (`SO_BINDTODEVICE`). List
the same provider once per tunnel and use `round_robin` to rotate connections
evenly between them:

```yaml
upstreams:
  - {name: socks-via-wg0, url: 'socks5://USER:PASS@provider:1080', interface: wg0}
  - {name: socks-via-wg1, url: 'socks5://USER:PASS@provider:1080', interface: wg1}
  - {name: socks-via-wg2, url: 'socks5://USER:PASS@provider:1080', interface: wg2}
balancing:
  strategy: round_robin
health:
  probe: socks5
```

Each entry has its own health state, so a broken tunnel only removes that
entry from the rotation. The same routing prerequisites apply: every interface
needs a route to the SOCKS5 provider.

### UDP handling

`udp_mode` controls forwarded UDP on the intercept interface:

```yaml
udp_mode: drop      # default: drop every forwarded UDP packet
udp_mode: direct    # pass all forwarded UDP
udp_mode: [443]     # drop these ports (e.g. force QUIC onto TCP), pass the rest
```

Traffic addressed to the host itself, the proxy's own WireGuard encapsulation
and host-originated DNS are never affected. Dropping UDP prevents QUIC from
bypassing the TCP-only proxy.

### ICMP handling

`icmp_mode` controls forwarded ICMP:

```yaml
icmp_mode: direct   # direct (default) | drop | tunnel
```

- `direct` passes ICMP through unchanged.
- `drop` drops non-local ICMP at eBPF; dropped packets appear in the direct
  view as `icmp · drop`.
- `tunnel` captures echo requests and relays them through a healthy WireGuard
  upstream (shown as `icmp · tunnel`). Only echo request/reply is tunneled;
  other ICMP types pass through.

ICMP addressed to the host itself is never dropped or captured. SOCKS5
upstreams cannot carry ICMP.
This is useful to prevent QUIC from bypassing the TCP-only proxy and leaking
the client's real IP.

### Balancing, failover and load balancing

The `balancing` section decides which healthy upstream a new connection uses.
Routing groups and priority tiers are applied first, so balancing only sees
the candidates of the selected group and lowest priority tier.

| Strategy | Behaviour | Use when |
|---|---|---|
| `weighted_random` (default) | Random among candidates, proportional to `weight`. | You want proportional load over many connections. |
| `round_robin` | Cycles through candidates; `weight` is ignored. | You want an even, predictable rotation across tunnels. |
| `least_latency` | Picks the candidate with the lowest health-probe EWMA latency. | Some upstreams are consistently faster. |
| `sticky` | Keeps a client IP on one upstream for `sticky_ttl` (default 10m), then re-picks; the first pick uses weights. | Session consistency matters (logins, video, captchas). |

The `strategy` field picks one of these; the section was called `selection`
before 0.7.0.

- Setting `enabled` to false in `health` turns probing off.
- `weight` (default 1) only affects `weighted_random`.
- `priority` (default 0) is a failover tier: lower values are used first, and
  higher tiers are only considered when all lower tiers are unhealthy.
- `max_attempts` (default 3) retries a failed connection on other upstreams.
  The section was called `selection` before 0.7.0.
- `allow_unhealthy` (default false) uses unhealthy upstreams when none are left.
- `sticky_ttl` (default 10m) is the sticky assignment lifetime.
- Health checks run per upstream with hysteresis (`fail_threshold` /
  `success_threshold`), a `probe` (tcp/socks5/connect) with a `target`, an
  EWMA latency and a short cooldown after a failed
  data connection. Probes: `tcp` (connect to the SOCKS port only), `socks5`
  (handshake and auth), `connect` (full CONNECT to `target`). For WireGuard,
  `tcp` and `connect` both dial the probe target through the tunnel. An
  upstream's own `health:` block overrides individual fields of the global
  defaults. A SOCKS5 upstream with
  `interface` set probes through that interface as well. Checks run every
  `interval` (default 15s) with a `timeout` (5s); `enabled: false` disables
  them.

### Relay

The `relay` section controls the userspace TCP relay.
`dial_timeout` bounds one upstream connection attempt (TCP connect plus
SOCKS negotiation, or the WireGuard dial); with `max_attempts` the total can be
higher. `idle_timeout` (default `0` = off) closes connections without traffic
in either direction; a non-zero value disables the zero-copy `splice` fast
path.

## Packages and containers

### Debian/Ubuntu package
```sh
make deb        # -> dist/socksgate_<version>_<arch>.deb
sudo apt install ./dist/socksgate_0.13.0_amd64.deb
```
The package installs `/usr/bin/socksgate`, the systemd unit and
`/etc/socksgate/config.yaml` (a conffile, so upgrades keep your credentials).
The postinst creates the `socksgate` user and enables the unit. If a
configuration already exists (for example from a source install), dpkg asks
what to do with it; keep the old one with
`sudo dpkg --force-confold --configure socksgate` or
`apt install -o Dpkg::Options::="--force-confold" ./socksgate_*.deb`.

### Container
```sh
docker compose up -d          # see docker-compose.yml
# or:
docker run --rm --network host \
  --cap-add BPF --cap-add NET_ADMIN --cap-add NET_RAW --cap-add PERFMON \
  --ulimit memlock=-1 --ulimit nofile=1048576 \
  -v /etc/socksgate:/etc/socksgate socksgate
```
Host networking and the capabilities are required to intercept the host's
traffic. A Kubernetes DaemonSet is in
[`deploy/k8s/socksgate.yaml`](deploy/k8s/socksgate.yaml); its namespace must
allow the privileged Pod Security level. The image is published to
`ghcr.io/whippingboy01/socksgate`. Flatpak and Snap are not suitable: they
cannot grant the required BPF/networking capabilities.

## Run

```sh
sudo bin/socksgate -config config.yaml
```

Then make clients use the box as their gateway (or route selected traffic to
it). All forwarded TCP traffic arriving on the detected interface is sent to
the upstreams.

### systemd

A hardened unit is included in [`deploy/socksgate.service`](deploy/socksgate.service).
It runs as a dedicated `socksgate` user with only
`CAP_BPF`, `CAP_NET_ADMIN`, `CAP_NET_RAW` and `CAP_PERFMON`,
`NoNewPrivileges`, a read-only filesystem and an explicit `LimitNOFILE`. Install instructions are in the unit's
header comment.

## Performance

The data path is deliberately short:

- The redirect is pure TC eBPF: two hash lookups and incremental checksum
  updates per packet. Non-intercept egress packets and locally addressed
  ingress packets exit before the TCP header is parsed.
- The userspace relay uses `io.Copy` on TCP sockets, which uses `splice` on
  Linux: zero-copy, zero allocations per connection in the default
  configuration (`idle_timeout: 0`). Setting an idle timeout disables splice,
  because reads must go through userspace to refresh the deadline.
- `GOMAXPROCS`, `GOMEMLIMIT` and the flow-table size are derived from the
  machine's CPUs and RAM (see Resource tuning). One goroutine per connection
  scales across cores.

Microbenchmarks on the development machine (12th Gen Intel i7-1255U):

```
BenchmarkRelay-12                 40980 ns/op   6396.83 MB/s   0 B/op   0 allocs/op
BenchmarkParseTLSClientHello-12      53.70 ns/op   1415 MB/s       1 alloc/op
BenchmarkParseHTTPHost-12           112.3 ns/op     703 MB/s       1 alloc/op
```

End-to-end through the complete data path (client container -> socksgate on
a Docker bridge -> local SOCKS5 upstream -> iperf3 server, TCP only):

| Streams | Throughput | Gateway CPU |
|---------|-----------|-------------|
| 1       | 29.6 Gbit/s | 167% of one core |
| 10      | 82.0 Gbit/s | 334% |
| 100     | 56.5 Gbit/s | 379% (retransmits; client/loopback became the bottleneck) |

These are host-local Docker bridge numbers on the development machine, not a
WAN measurement; the 100-stream run shows the client side saturating, so 10
streams is the meaningful peak. CPU is the gateway container's cgroup usage,
which includes socksgate and the benchmark's local SOCKS5 server. eBPF
counters confirmed that the traffic was actually redirected
(`redirected_packets` in the hundreds of thousands, two new flows per iperf3
run).

Run the microbenchmarks yourself:

```sh
go test ./internal/socks -run '^$' -bench BenchmarkRelay -benchtime 5s
go test ./internal/sniff -run '^$' -bench . -benchmem
```

A fair comparison against dae, honk or hev-socks5-tproxy needs the same
topology (client netns -> gateway -> upstream SOCKS5 server -> target), the
same MTU and upstream, and TCP-only traffic for a like-for-like number
(dae/honk also do UDP, DNS, routing and much more control-plane work;
hev-socks5-tproxy is a C data plane). Suggested harness:

```sh
# client netns -> veth -> socksgate gateway -> local SOCKS5 upstream -> iperf3
iperf3 -c <target> -t 30            # single stream
iperf3 -c <target> -t 30 -P 10      # parallel streams
# repeat for each proxy, record Gbps and CPU% (pidstat/perf)
```

Without running that harness on your hardware, no parity claim is made; the
relay measurement above shows the Go side is not the bottleneck on typical
access links.

## API and web UI (optional)

Set `admin.listen` to enable the embedded web UI and REST API:

```yaml
admin:
  listen: "127.0.0.1:9090"
  token: ""            # bearer token for /api and /metrics; set it if exposed
  readonly_token: ""   # optional: monitoring-only token (requires token)
  gui: true
  # tls: auto          # auto = HTTPS on non-loopback; true/false overrides
  # tls_cert: /etc/socksgate/server.crt
  # tls_key: /etc/socksgate/server.key
```

Without `tls_cert`/`tls_key`, a self-signed certificate is generated in memory
when TLS is enabled, so browsers will show a certificate warning.

The `admin` fields are `listen` (HTTP address), `token`, `readonly_token`,
`gui` (serve the web UI, default true) and `tls` (`auto`, `true` or `false`),
plus `tls_cert`/`tls_key`.

When `admin.token` is set, send `Authorization: Bearer <token>` on every
`/api/v1/*` and `/metrics` request. `admin.readonly_token` is an optional second
token that only grants access to the read-only monitoring endpoints
(`/api/v1/status`, `/api/v1/upstreams`, `/api/v1/flows`, `/api/v1/monitor` and
`/metrics`); it can never read or change the configuration. `/healthz`,
`/readyz`, `/api/openapi.yaml` and `/api/docs` are always open.

| Method | Path | Description |
|--------|------|-------------|
| GET | `/healthz` | Liveness |
| GET | `/readyz` | 200 if at least one upstream is healthy, else 503 |
| GET | `/api/v1/status` | Version, uptime, interface, intercept address, upstreams, connection counters, process CPU/RAM/threads/goroutines/load, eBPF counters |
| GET | `/api/v1/upstreams` | Per-upstream health, latency, counters and bytes |
| GET | `/api/v1/flows` | Active redirect flows (filters below) |
| GET | `/api/v1/monitor` | Compact monitoring snapshot: readiness, upstream summary, connection/process/eBPF counters |
| GET | `/api/v1/config` | Current configuration as YAML (secrets redacted) |
| PUT | `/api/v1/config` | Validate, optionally persist and hot-apply |
| POST | `/api/v1/config/validate` | Validate without applying |
| GET | `/api/openapi.yaml` | OpenAPI 3 specification |
| GET | `/api/docs` | Swagger UI |
| GET | `/metrics` | Prometheus metrics |

`/api/v1/flows` accepts `limit` (1-4096), `src` and `dst` (`IP`, `IP:port` or
`CIDR`), `upstream` (name substring), `group` (routing group substring) and
`domain` (substring):

```sh
curl -s 'http://127.0.0.1:9090/api/v1/flows?limit=50&dst=93.184.216.0/24' | jq
```

Configuration workflow:

```sh
# Read the current document (passwords/tokens appear as __SOCKSGATE_SECRET__)
curl -s http://127.0.0.1:9090/api/v1/config | jq -r .yaml > config.yaml

# Validate
jq -Rs '{yaml: .}' config.yaml | curl -s -X POST \
  -H 'Content-Type: application/json' --data-binary @- \
  http://127.0.0.1:9090/api/v1/config/validate

# Write to disk and apply
jq -Rs '{yaml: ., persist: true}' config.yaml | curl -s -X PUT \
  -H 'Content-Type: application/json' --data-binary @- \
  http://127.0.0.1:9090/api/v1/config
```

The config editor shows secrets redacted as `__SOCKSGATE_SECRET__`; submitting an
unchanged placeholder restores the running secret. Each document carries a
`revision`: if the configuration changed on the server since you loaded it, a
save is rejected with **409** instead of silently overwriting the newer version.
The configuration file is owned by the service; before the first save through
the API the previous file is kept as `config.yaml.orig` (mode 0600). Saving writes the document
back to the path socksgate was started with (mode 0600). Changes to
`upstreams`, `balancing`, `health`, `routing` and `relay.dial_timeout` are
hot-applied by swapping the upstream pool; `udp_mode` and `icmp_mode`
update the eBPF datapath, `log_level` updates the logger,
`sniff`/`relay.idle_timeout` update the listener and admin tokens/GUI update the
HTTP server live, and `wireguard` reconciles the tunnels in place. Only
changes to `admin.listen`/TLS need a restart.

Web UI: `http://127.0.0.1:9090/` – overview with live CPU, memory, OS threads,
goroutines and load, per-upstream latency/throughput graphs, active flows
(with the chosen upstream) and a config editor. Swagger UI (`swagger-ui-dist` 5.36.0, Apache-2.0) is vendored under
`internal/admin/ui/swagger/` and served locally, so the API and the OpenAPI
document work offline.

## Debugging

Debugging is also available on stderr:

- `log_level: debug` logs every intercepted connection with client, original
  destination, sniffed target host name, chosen upstream, bytes in each
  direction and duration.
- `SIGUSR1` dumps the eBPF counters (ingress packets, redirected packets,
  egress packets, new flows) and up to 256 active redirect flows
  (`client -> original destination`, chosen upstream, group, age). Individual
  flows are logged at debug level.

```sh
kill -USR1 $(pidof socksgate)
```

Startup logs show the detected interface/address, the reserved intercept
port, pinned upstream addresses, resource limits and the flow table size.

## Testing

```sh
make test          # unit tests (no privileges needed)
make test-ebpf     # BPF_PROG_TEST_RUN data-path test, needs root
```

The eBPF test loads the programs with the kernel verifier, feeds a SYN through
the ingress program and a reply through the egress program, and verifies the
rewritten addresses/ports **and** the IPv4/TCP checksums. Without root it is
skipped. It can also be run in a privileged container:

```sh
CGO_ENABLED=0 go test -c -o /tmp/redirect.test ./internal/redirect
docker run --rm --privileged --network none -v /tmp/redirect.test:/test \
  debian:trixie-slim /test -test.run TestTCDataPath -test.v
```

Continuous fuzzing of the SNI/Host parser:

```sh
go test ./internal/sniff -run '^$' -fuzz FuzzParse -fuzztime 60s
```

## Limitations

- **IPv4 TCP only.** UDP (QUIC, plain DNS, SOCKS5 UDP ASSOCIATE) is not
  intercepted. IPv6 is not intercepted.
- Traffic addressed to the host itself is deliberately not intercepted (see
  loop avoidance), so the box cannot proxy connections to its own services.
- IP fragments after the first fragment are not rewritten; they are passed
  through. Normal TCP traffic avoids fragmentation via MSS.
- One intercept interface per process.
- UDP is not proxied. It can only be blocked (see below) so clients fall back
  to TCP.
- Little-endian Linux only: the embedded eBPF object is `bpfel`.
- TLS is not terminated; only the ClientHello SNI is parsed. Protocols without
  a recoverable name fall back to the destination IP.
- The intercept listener has no authentication of its own; keep it reachable
  only from the gateway network.
- Strict reverse-path filtering (`rp_filter`) can drop rewritten packets in
  asymmetric setups; tune it if needed.
- Upstream SOCKS5 providers must support domain-name CONNECT for the
  SNI/Host feature; otherwise disable `sniff` and use the IP.
- The sniffed host name is a client-supplied hint. It is only used for SOCKS5
  providers, which resolve it, so it can intentionally differ from the IP the
  client connected to (CDN/vhosting). Disable `sniff` to always use the IP.

## Security notes

- The proxy needs elevated privileges for eBPF and, for WireGuard upstreams,
  `CAP_NET_RAW`.
- Upstream credentials are read from the config file; protect it.
- Intercepted traffic is not decrypted, but it is relayed through the
  configured upstream providers: treat them as trusted for the traffic you
  route.

## Contributing

Issues and pull requests are welcome. Run `make test` (and `make test-ebpf` as
root, or the container command above) before submitting. Dependencies are
updated by Dependabot and GitHub Actions are pinned by commit SHA.

## Prior art and credits

The design was inspired by the public documentation and architecture of:

- [dae](https://github.com/daeuniverse/dae) – eBPF-based transparent proxy.
- [honk](https://github.com/daeuniverse/honk) – eBPF datapath and transparent proxy design.
- [hev-socks5-tproxy](https://github.com/heiher/hev-socks5-tproxy) – lightweight SOCKS5 transparent proxy and performance reference.

No source code was copied from these projects. socksgate is built with:

- [cilium/ebpf](https://github.com/cilium/ebpf) (MIT) – eBPF loading, maps and TCX.
- [golang.org/x/sys](https://pkg.go.dev/golang.org/x/sys) (BSD-3-Clause) – netlink and syscalls.
- [vishvananda/netlink](https://github.com/vishvananda/netlink) (Apache-2.0) – link, route and rule management.
- [wireguard/wgctrl](https://pkg.go.dev/golang.zx2c4.com/wireguard/wgctrl) (MIT) – WireGuard device configuration.
- [gopkg.in/yaml.v3](https://pkg.go.dev/gopkg.in/yaml.v3) (MIT/Apache-2.0) – configuration parsing.
- The Linux kernel's TC/eBPF and `/proc` interfaces.

### Releasing

The project follows Semantic Versioning with annotated `vX.Y.Z` tags.

- **patch** (`0.6.x`): bug fixes and internal changes only.
- **minor** (`0.x.0`): new features; before 1.0 a minor release may also
  contain breaking changes (call them out under Changed/Removed).
- **major** (`1.0.0`): when the configuration format and API are declared
  stable.

Checklist:

1. Move `[Unreleased]` entries in `CHANGELOG.md` to `[X.Y.Z] - YYYY-MM-DD`.
2. Set `var version` in `cmd/socksgate/main.go` and `info.version` in
   `internal/admin/openapi.yaml` (the release workflow overrides the binary
   version with the tag).
3. Run `make test` and `make test-ebpf` (or wait for CI).
4. Commit `release: vX.Y.Z`, push and wait for CI to pass.
5. `git tag -a vX.Y.Z -m "socksgate X.Y.Z" && git push origin vX.Y.Z` –
   the release workflow builds linux/amd64+arm64 binaries and `.deb` packages,
   publishes the multi-arch container image to GHCR, and attaches checksums,
   the SBOM and the provenance attestation.

## License

MIT – see [LICENSE](LICENSE).

The eBPF object declares `"GPL"` in its license section so it can use GPL-only
kernel helpers. That is metadata for the kernel loader and does not change the
project's MIT license.
