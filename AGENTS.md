# AGENTS.md – socksgate

Transparent IPv4/TCP gateway: eBPF (TCX) redirects traffic to a local listener,
which relays it through SOCKS5/WireGuard upstreams. Single Go module
(`module socksgate`), entrypoint `cmd/socksgate/main.go`.

## Toolchain
- Go 1.27.5 exactly (`go.mod`): older 1.27.x has net/http/encoding-json CVEs that
  fail `govulncheck`.
- The eBPF object is compiled by `make bpf` with `clang -target bpf`, or `zig cc`
  when clang is missing. `internal/redirect/bpf/tc_redirect.o` is **checked in**
  because it is `go:embed`-ed – rebuild it after editing `tc_redirect.c`.
- `make build` always rebuilds the BPF object when `.c` is newer, and fails
  without clang/zig. To build without a BPF toolchain, use
  `go build ./cmd/socksgate` directly.
- `bin/socksgate` is stale until you rebuild – check `-version` before blaming code.

## Commands
```sh
make build                 # BPF + static Go binary (CGO_ENABLED=0)
go test ./...              # unit tests, no privileges needed
make test-ebpf             # privileged eBPF tests (root; skips otherwise)
sudo go test ./internal/wireguard -v   # needs root + kernel WireGuard
go test ./internal/sniff -run '^$' -fuzz FuzzParse -fuzztime 60s
make install-system        # install + create socksgate user + enable/restart service
make deb                   # Debian package -> dist/socksgate_<version>_<arch>.deb
go run ./cmd/socksgate -config config.yaml -check   # validate config
```
Single test: `go test ./internal/upstream -run TestStickySelection -v`.
The integration test needs root and `ip`:
`sudo go test ./internal/integration -v` (client -> gateway -> SOCKS5 -> target).

## Testing without root
The kernel here has no WireGuard and no FIB rules, so `internal/wireguard` and
kernel-dependent tests skip in the sandbox. Run the privileged tests in a
container (`docker run --rm --privileged --user 0:0 --network none -v ...`)
or on the test server.

## Hard-won gotchas
- **TC ingress runs before netfilter.** DSCP set by a firewall on the same host
  is invisible to the eBPF program; mark earlier (client/upstream FTD).
- **Never intercept traffic to local IPs.** All interface addresses must be in
  `local_ip_map`; interfaces created at runtime need `UpdateLocalIPs`.
- **Config wiring is the most common bug class**: a field parsed and stored but
  never passed to `redirect.Attach` or `upstream.NewPool` (this happened with
  `block_udp_ports`, `tunnel_icmp`, routing rules and `sticky_ttl`). For every
  config field, trace `config → main → gateway/buildPool → redirect.Attach` and
  add a test that fails when the wiring is missing.
- **Admin-updates return `applied` and `restart_required`.** Only
  `admin.listen`/TLS need a restart. `wireguard` reconciles in place.
- **The admin HTTP server embeds the UI**: `internal/admin/ui/*.html` and
  `openapi.yaml` change only after a rebuild.

## eBPF data path
`internal/redirect/bpf/tc_redirect.c` + `internal/redirect/redirect.go`.
- Map layouts are duplicated between C and Go – keep sizes/offsets
  (`flowValueSize`, `configValueSize`, `upstreamOffset`, …) in sync.
- Helper calls (e.g. `bpf_skb_store_bytes`) invalidate packet pointers: re-parse
  after them and use `skb->data + offset`, never re-read `p.ip->field`.
- The verifier requires non-zero possible lengths (`bpf_skb_load_bytes`).
- The verifier can demand `CAP_PERFMON` for variable packet offsets on newer
  kernels, even with `CAP_BPF`.
- IPv4/TCP only; UDP can be dropped (`udp_mode`) but never proxied.

## UI verification
`internal/admin/ui/index.html` is plain JS inside one HTML file.
- `esprima` only checks syntax – it missed a duplicate `const` that broke the
  whole script. Also check for duplicate ids and stale DOM references.
- Best check: headless browser via CDP (Brave is available at
  `/opt/brave.com/brave/brave-browser`; Edge can be unpacked from its .deb),
  evaluate `state`/DOM and look for `Runtime.exceptionThrown`.
- Animations are disabled by `prefers-reduced-motion: reduce` (the motion
  toggle overrides it).

## Performance
- Relay uses `io.Copy` → `splice`: 0 allocs/op. A non-zero `idle_timeout`
  disables splice.
- Flow map is sized from RAM; keep hot paths allocation-free.

## Automation
- Dependabot, CodeQL, a daily scheduled `govulncheck` and a daily check for new
  Go patch releases run on GitHub (`.github/workflows/`). Issues are opened
  automatically when one fails.
- `TestEverySettingIsDocumented` fails when a YAML field is missing from
  README.md or the in-app `/docs` page – update both when adding a setting.

## Packaging
- `make deb` wraps `make install DESTDIR=... PREFIX=/usr` with dpkg-deb; the
  maintainer scripts live in `deploy/deb/`.
- `Dockerfile` (scratch runtime), `docker-compose.yml` and
  `deploy/k8s/socksgate.yaml` need host networking and the BPF/NET_ADMIN/
  NET_RAW/PERFMON capabilities.
- The release workflow publishes `.deb` files and the GHCR image on tags.

## Release
SemVer, annotated `vX.Y.Z` tags. Patch = fixes, minor = features (may be
breaking before 1.0). Procedure (also in README):
1. Move `[Unreleased]` to `[X.Y.Z] - date` in `CHANGELOG.md`.
2. Set `var version` in `cmd/socksgate/main.go` and `info.version` in
   `internal/admin/openapi.yaml`.
3. Commit `release: vX.Y.Z`, push, wait for CI (test + eBPF jobs).
4. `git tag -a vX.Y.Z -m "socksgate X.Y.Z" && git push origin vX.Y.Z`; the
   release workflow publishes binaries, checksums, SBOM and provenance.
