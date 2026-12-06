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
