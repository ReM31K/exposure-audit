# Architecture and Repository Structure

This document describes the current Go implementation of `exposure-audit` and its planned integration points. For usage, see [README](../README.md); for function-level contracts, see [INTERFACES](INTERFACES.md).

## Component layout

```text
exposure-audit/
├── cmd/
│   └── exposure-audit/
│       ├── main.go                 # Entry point, CLI error/help handling, mode dispatch
│       ├── dns_mode.go             # DNS-only processing, printing, summary, exit status
│       └── *_test.go               # Entry point and DNS-mode tests
├── internal/
│   ├── cli/
│   │   ├── parser.go              # Arguments, defaults, domain file
│   │   └── *_test.go
│   ├── domain/
│   │   ├── validator.go           # Domain normalization/validation
│   │   └── *_test.go
│   ├── dns/
│   │   ├── client.go              # Configured DNS resolver and A/AAAA selection
│   │   ├── spf.go                 # DNS-01
│   │   ├── dmarc.go               # DNS-02
│   │   ├── caa.go                 # DNS-03
│   │   ├── dnssec.go              # DNS-04
│   │   ├── ns.go                  # DNS-05
│   │   ├── cname.go               # DNS-06
│   │   └── *_test.go              # Deterministic DNS unit tests
│   ├── audit/
│   │   ├── contracts.go           # DNS/TLS/HTTP integration interfaces
│   │   ├── dns_runner.go          # Executes six DNS rules in specification order
│   │   └── dns_runner_test.go
│   └── model/
│       └── models.go              # Shared data types
├── docs/
│   ├── ARCHITECTURE.md
│   ├── INTERFACES.md
│   └── TESTING.md
├── go.mod
└── go.sum
```

Test files ending in `_test.go` are part of the Go test suite and **should not** be removed when cleaning documentation. Package names and import paths follow the `module exposure-audit` declaration.

## Implemented DNS execution path

```text
CLI arguments
   │
   ▼
cli.Parse()  ──→  domain.Normalize() / domain file validation
   │
   ├── help  ──→ help text, exit 0
   ├── error ──→ stderr, exit 2
   ▼
cmd/exposure-audit.runWith()
   │
   ├── -checks DNS ──→ runDNSMode()
   │                     │
   │                     ▼
   │                audit.NewDNSRunner(config)
   │                     │
   │                     ├── Resolve(A, AAAA)
   │                     └── Audit()
   │                         ├── DNS-01: CheckSPF
   │                         ├── DNS-02: CheckDMARC
   │                         ├── DNS-03: CheckCAA
   │                         ├── DNS-04: CheckDNSSEC
   │                         ├── DNS-05: CheckNS
   │                         └── DNS-06: CheckCNAME
   │                     │
   │                     ▼
   │                Output and per-domain summary
   │                     │
   │                     ▼
   │                Exit 0 or 1
   │
   └── TLS/HTTP/ALL ──→ not yet integrated, exit 1
```

### Responsibilities and boundaries

**`cmd/exposure-audit`** owns process behavior: help, errors, DNS-only printing, severity filtering, summaries and exit codes. The current DNS-mode formatter lives here; a final `internal/output` package may replace it after the rest of the team merges its work.

**`internal/cli`** reads arguments and optional files; all validation occurs before the first network request. The normalized and deduplicated domains are stored in `model.Config.Domains`.

**`internal/domain`** validates one domain and normalizes it to lower-case ASCII representation. It does not perform DNS lookups.

**`internal/dns`** owns network DNS queries and the six DNS rule implementations. Production DNS requests use the configured resolver's **port 53**. UDP is attempted first, and TCP is used if the UDP response is marked truncated. Unit tests can replace network operations with deterministic fakes. This package returns data; it does not print terminal output.

**`internal/audit`** defines interfaces shared across DNS/TLS/HTTP and provides `DNSRunner` as the DNS-specific implementation. `DNSRunner` produces results in the fixed DNS-01 to DNS-06 order.

**`internal/model`** contains common enums and structs used to keep package dependencies one-way and avoid cyclic imports.

## DNS resolution and rule behavior

- A and AAAA are queried through the configured DNS server; the first usable A result is preferred, then the first AAAA.
- DNS checks run even when target address selection fails; individual rule errors are handled by each check.
- NXDOMAIN and a successful response with no records are not automatically transport failures.
- DNS server failures, refused replies, timeouts, and other query errors can lead the affected rule to `SKIP`.
- For DNSSEC, the implementation checks for a DS record for the SOA-discovered zone and the `AD` flag on a DNSSEC-requested A reply. It does not implement its own signature-validation engine.
- DNS-06 checks CNAME loops, nonexistent targets and chains longer than eight hops.

## Planned TLS/HTTP integration

The shared contracts already define `TLSAuditor` and `HTTPAuditor`, but the currently reviewed `main.go` does **not** dispatch to them. Planned order for `ALL` is DNS → TLS → HTTP, with a selected IP from DNS resolution and an explicit TLS handshake state passed to HTTP.

The full specification distinguishes **failed TLS handshakes** (which cause dependent checks to skip) from **completed but untrusted certificate handshakes** (which must not suppress all subsequent TLS/HTTPS checks). Preserve this distinction during integration.

## Collaboration notes

- Avoid changing `internal/model` interfaces without coordinating with the other module owners.
- Keep all DNS checks returning `model.RuleResult` rather than printing directly.
- Run unit tests before opening/merging a pull request.
- When making changes to `main.go`, review existing team branches to avoid overwriting TLS/HTTP work.
- Keep the university specification and White-box Testing report as separate deliverables; this documentation focuses on the source code.
