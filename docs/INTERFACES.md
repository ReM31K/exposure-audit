# Internal Interfaces and Integration Contracts

This file reflects the interfaces currently declared in the repository and explains how the next modules should connect. The **Group 09 specification** remains authoritative for behavior.

## Shared models: `internal/model/models.go`

### `model.Config`

| Field | Type | Meaning |
| --- | --- | --- |
| `Verbose` | `bool` | Print evidence and verification commands |
| `Checks` | `model.CheckGroup` | `ALL`, `DNS`, `TLS`, `HTTP` |
| `Severity` | `model.SeverityFilter` | Empty string / `WARN` / `FAIL` |
| `TimeoutSeconds` | `int` | Timeout for each network operation |
| `Resolver` | `string` | DNS resolver IP (IPv4 or IPv6) |
| `InputFile` | `string` | Optional source file path |
| `Domains` | `[]string` | Normalized domains; file entries before CLI entries |

### `model.Target`

```go
type Target struct {
    Domain string
    IP     netip.Addr
}
```

`IP.IsValid() == false` means no usable address was selected. If an A record is available, prefer its first usable IPv4 address; otherwise use the first usable AAAA IPv6 address.

### `model.RuleResult`

```go
type RuleResult struct {
    RuleID        string
    Status        Status // PASS, WARN, FAIL or SKIP
    Message       string
    Evidence      string
    VerifyCommand string
}
```

This is the declaration used inside package `model`. Callers in other packages refer to its type as `model.RuleResult`.

Rule packages should **return** results. They should not print results to stdout or stderr. The formatting layer handles `-verbose`, `-severity`, summaries, and exit codes.

### `model.TLSState`

```go
type TLSState struct {
    HandshakeCompleted bool
    CertificateTrusted bool
    PeerCertificates   []*x509.Certificate
    FailureReason      string
    TimedOut           bool
}
```

`TimedOut` is true when the handshake failed because a network operation exceeded `TimeoutSeconds`; TLS-01 is then SKIP instead of FAIL. HTTP consumers may ignore it and rely on `HandshakeCompleted`.

Do not treat `CertificateTrusted == false` as equivalent to `HandshakeCompleted == false`. A handshake with an invalid certificate may still yield information required by other TLS and HTTPS checks.

## Audit interfaces: `internal/audit/contracts.go`

```go
type DNSAuditor interface {
    Resolve(ctx context.Context, domainName string, cfg model.Config) (model.Target, error)
    Audit(ctx context.Context, domainName string, cfg model.Config) []model.RuleResult
}

type TLSAuditor interface {
    Connect(ctx context.Context, target model.Target, cfg model.Config) model.TLSState
    Audit(ctx context.Context, target model.Target, cfg model.Config, state model.TLSState) []model.RuleResult
}

type HTTPAuditor interface {
    Audit(ctx context.Context, target model.Target, cfg model.Config, tlsState model.TLSState) []model.RuleResult
}
```

These are **declared contracts**, not evidence that TLS and HTTP implementations already exist in `main`.

## DNS APIs: `internal/dns`

### Transport and address selection

```go
client, err := dns.NewClient(cfg)
if err != nil {
    // Handle invalid resolver or timeout configuration.
}

target, err := client.Resolve(ctx, "example.org")
// target.Domain is populated; target.IP may be invalid if no address exists.

answer, err := client.Query(ctx, "example.org", mdns.TypeTXT, false)
// Answer is a *mdns.Msg (github.com/miekg/dns).
```

`dns.Querier` is the network-independent rule dependency:

```go
type Querier interface {
    Query(ctx context.Context, name string, recordType uint16, requestDNSSEC bool) (*mdns.Msg, error)
}
```

Production requests use UDP with TCP retry on truncated replies; a DNSSEC query sets the EDNS0 DO bit. NXDOMAIN and NOERROR/NODATA are returned as meaningful replies rather than automatically raised as transport errors.

### DNS-01 through DNS-06

The following exported rule functions accept the same four arguments: `(ctx context.Context, querier dns.Querier, domainName string, resolverIP string)` and return `model.RuleResult`:

```go
dns.CheckSPF(ctx, querier, domainName, resolverIP)     // DNS-01
dns.CheckDMARC(ctx, querier, domainName, resolverIP)   // DNS-02
dns.CheckCAA(ctx, querier, domainName, resolverIP)     // DNS-03
dns.CheckDNSSEC(ctx, querier, domainName, resolverIP)  // DNS-04
dns.CheckNS(ctx, querier, domainName, resolverIP)      // DNS-05
dns.CheckCNAME(ctx, querier, domainName, resolverIP)   // DNS-06
```

### DNS orchestration

`audit.NewDNSRunner(cfg)` constructs a runner using the configured DNS resolver. The resulting `DNSRunner` implements `audit.DNSAuditor` and calls the six checks in numeric order. The entry point currently uses it only when `cfg.Checks == model.ChecksDNS`.

## TLS APIs: `internal/tls`

`tls.NewAuditor()` returns an `*Auditor` that implements `audit.TLSAuditor` and trusts the system (Docker image) root certificates. `Connect` performs the main handshake with `target.IP:443` and SNI = domain. `Audit` returns TLS-01..TLS-04 in order. Import it with an alias (for example `tlsaudit`) to avoid confusion with `crypto/tls`.

`tls.IsTimeout(err)` reports whether an error, or any error joined into it, is a timeout (`context.DeadlineExceeded` or a `net.Error` with `Timeout()`). Use it to decide SKIP instead of FAIL for network failures.

### TLS orchestration

`-checks TLS` resolves each domain with the DNS runner's `Resolve` (DNS rules are not run), then calls `Connect` and `Audit`. If no address was found because resolution timed out, `Connect` is not called and the state has `TimedOut = true`: TLS-01 is SKIP ("Timeout after N s") and TLS-02..TLS-04 are SKIP. With no address for any other reason, `Connect` returns "No IP address available for <D>": TLS-01 FAIL and TLS-02..TLS-04 SKIP.

## Output and execution contract

- Help is printed to stdout; invalid arguments are printed to stderr with exit code `2`.
- `-checks DNS` runs six DNS checks per domain, then prints a summary.
- `-severity WARN` displays WARN and FAIL; `-severity FAIL` displays FAIL; no filter displays all statuses. **All results still count toward summaries and exit codes**.
- `-verbose` displays `Evidence` and `VerifyCommand`. Verification commands are suggestions, never executed by the application.
- `-checks TLS` runs TLS-01..TLS-04 per domain with the same header, result-line, verbose, severity and summary format as DNS (shared `printDomain` in `cmd/exposure-audit/output.go`).
- At least one FAIL produces exit code `1`; otherwise DNS and TLS modes exit `0`.
- `HTTP` and `ALL` are parsed but **not yet dispatched** by current `main.go`. They return an explicit not-implemented message and code `1` until the HTTP module is merged.

## Rules for future integrations

1. Keep input parsing and validation entirely before network calls.
2. Reuse shared model structs rather than inventing parallel result types.
3. Keep DNS/TLS/HTTP rule implementations independent of printing.
4. Always distinguish missing records (`WARN`/`FAIL` per rule) from operational failures (`SKIP`).
5. For `ALL`, follow DNS → TLS → HTTP and preserve selected group behavior.
6. If only HTTP is selected, the TLS connection may still be necessary, but TLS rules must not be printed unless selected.
7. Write deterministic tests using interfaces/fakes. Branch coverage must be measured explicitly: ordinary `go test -cover` reports statement coverage, not branch coverage.
