# Exposure Audit — shared integration contracts (draft)

The authoritative specification is `exposure-audit-specification-group-09.pdf`.

This starter is a development milestone, NOT the final program. Team members should review the contracts before implementing rule modules.

## Shared types

- `model.Config`: CLI settings and normalized list of domains, including group selector, output severity filter, per-operation timeout, resolver and verbose flag.
- `model.Target`: domain plus **one** selected IP address (first A; otherwise first AAAA).
- `model.RuleResult`: `RuleID`, `Status`, `Message`, `Evidence`, `VerifyCommand`. Return values; do not print inside DNS/TLS/HTTP packages.
- `model.TLSState`: tracks handshake completion independently from cert trust. An invalid cert MUST NOT stop other TLS and HTTPS checks.

## Coordination rules

1. `main.go` handles `-help`, input errors (exit 2) and eventually calls the audit runner.
2. All input validation MUST happen before network activity.
3. DNS establishes IP selection. If `-checks HTTP`, do not display TLS rules, but TLS connection status is still necessary.
4. DNS, TLS, HTTP rule groups are run in that order; selected-group rules only.
5. Each rule returns one result. Output package prints every selected domain summary and filters visible results according to `-severity` without changing the summary/exit code.
6. TLS-01 FAIL and dependent rules SKIP when connection/handshake is impossible. A completed handshake with a bad cert is TLS-01 FAIL, but TLS-02..04 and HTTP-02..07 still run.
7. `-verbose` prints evidence and an equivalent command: the application itself must NOT execute `dig`, `openssl` or `curl`.
8. Tests should use fakes/mocks for DNS/TLS/HTTP network responses to keep branch tests repeatable.
9. Docker image must contain CA roots and be referenced by digest; final Go binary build must be checked for static dependencies.

## Package responsibilities

- Person 1: `internal/cli`, `internal/domain`, `internal/dns`
- Person 2: `internal/tlsaudit`
- David: `internal/httpaudit`, `internal/output`, Dockerfile
- Shared/integration: `internal/model`, `internal/audit`, `cmd/exposure-audit/main.go`

## Starter commands

```powershell
go test ./...
go run ./cmd/exposure-audit -help
go run ./cmd/exposure-audit -t 0 example.org
go run ./cmd/exposure-audit example.org
```

Last command reports `Not implemented yet` until the audit runner is integrated.
