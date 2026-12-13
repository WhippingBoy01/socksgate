# Security policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's
**Security → Report a vulnerability** (Security Advisories) on this
repository. Do not open a public issue for security problems.

Please include:

- affected version or commit,
- reproduction steps or a proof of concept,
- impact assessment (what an attacker could achieve),
- any suggested fix.

## Supported versions

Only the latest release on `main` receives security fixes while the project is
in the 0.x series.

## Scope

In scope: the Go control plane (`cmd`, `internal`), the eBPF programs in
`internal/redirect/bpf`, the HTTP API/UI, and the configuration handling.

Out of scope: upstream providers' infrastructure, the WireGuard
implementations, and issues that require the attacker to already control the
host or the configuration file.

## Security measures

### Least privilege and isolation

- Runs as an unprivileged service user with only `CAP_BPF`, `CAP_NET_ADMIN`,
  `CAP_NET_RAW` and `CAP_PERFMON` instead of full root.
- The shipped systemd unit sets `NoNewPrivileges`, `ProtectSystem=strict`,
  `ProtectHome`, `PrivateTmp`, `RestrictAddressFamilies`, `LimitNOFILE` and
  `LimitMEMLOCK`.
- The admin API binds to `127.0.0.1` by default and refuses to start on a
  non-loopback address without a bearer token.
- HTTPS is enabled automatically on non-loopback addresses, with an explicit
  certificate or an in-memory self-signed fallback (TLS 1.2+, HSTS).

### Input handling

- The eBPF programs bounds-check every packet access; the kernel verifier is
  part of the test suite.
- The SNI/Host parser is bounded by timeout and byte count, validates host
  names strictly and is fuzz-tested (`FuzzParse`).
- JSON API input is size-limited, rejects unknown fields and requires
  `Content-Type: application/json`.
- WireGuard keys, addresses, endpoints and routing rules are validated before
  use; managed interfaces are only deleted when socksgate created them as
  WireGuard.

### Secrets

- Passwords, tokens and WireGuard private/preshared keys are redacted from API
  responses and restored when an unchanged placeholder is submitted.
- A warning is logged when the configuration file is readable by other users;
  installed configurations are mode 0600.
- Config updates are revision-checked (HTTP 409 on concurrent edits), and the
  file from before the first API save is kept as `config.yaml.orig`.
- Removing the admin token at runtime is refused while the API listens on a
  non-loopback address.

### Supply chain

- Dependencies are tracked by Dependabot; GitHub Actions are pinned by commit
  SHA.
- `govulncheck` runs in CI, and releases include a CycloneDX SBOM, checksums
  and build provenance attestation.
- Swagger UI assets are version-pinned with Subresource Integrity.

### Verification

The following checks are run before releases:

```sh
govulncheck ./...            # Go vulnerability database
gosec ./...                  # static analysis
staticcheck ./...            # static analysis
go test -race ./...          # data races
go test ./internal/sniff -run '^$' -fuzz FuzzParse -fuzztime 60s
semgrep --config=p/golang --config=p/security-audit .
go test ./internal/redirect -run TestTCDataPath -v   # needs root
go test ./internal/wireguard -v                     # needs root + WireGuard
```

Last full run: no vulnerabilities from `govulncheck`; `staticcheck` and
Semgrep clean; `gosec` only reports the reviewed integer-conversion
(`G115`), unchecked-error (`G104`) and non-cryptographic-random (`G404`)
classes, none of which are security relevant here; race detector, fuzzing and
the eBPF/WireGuard kernel tests pass.
