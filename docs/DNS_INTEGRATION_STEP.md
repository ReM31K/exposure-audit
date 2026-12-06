# DNS-only integration milestone (Group 09)

This patch connects the existing DNS Resolver and DNS-01..DNS-06 checks to the
`exposure-audit` command when `-checks DNS` is selected.

## Files

- `internal/audit/dns_runner.go` — implementation of the shared `DNSAuditor` contract.
- `internal/audit/dns_runner_test.go` — offline tests of all six rules and their order.
- `cmd/exposure-audit/dns_mode.go` — prints DNS-only report, severity filtering, verbose evidence and summary.
- `cmd/exposure-audit/dns_mode_test.go` — offline tests of the report and exit status.
- `cmd/exposure-audit/main.go` — replaces the original **development placeholder** with a DNS-only entrypoint.

**Important:** Before replacing `main.go`, check that your current copy still
contains `Not implemented yet`. If teammates have changed `main.go`, merge the
`if cfg.Checks == model.ChecksDNS` block manually instead of overwriting their work.
No `internal/output`, `internal/tlsaudit`, or `internal/httpaudit` files are modified.

The command:

```powershell
go run ./cmd/exposure-audit -checks DNS example.org
```

prints six DNS rules and a per-domain summary. It uses the resolver from `-resolver`
and a per-operation timeout from `-timeout`. Only the DNS group has been
integrated: `-checks TLS`, `-checks HTTP` and the default `ALL` still report
"Not implemented yet" rather than suggesting a complete audit.

## Windows installation

From the repository root:

```powershell
Test-Path .\go.mod
Select-String -Path .\cmd\exposure-audit\main.go -Pattern "Not implemented yet"
Expand-Archive -Path "$HOME\Downloads\exposure_audit_dns_integration_step.zip" -DestinationPath "." -Force
go test -count=1 ./...
go vet ./...
```

An audit against a live domain requires Internet access; deterministic tests
use a fake DNS service and do not require Internet access.

## Branch coverage

```powershell
cd internal/audit
& "$(go env GOPATH)\bin\gobco.exe" -branch
cd ../..
cd cmd/exposure-audit
& "$(go env GOPATH)\bin\gobco.exe" -branch
cd ../..
```

`go test -cover` reports **statement coverage**, not branch coverage. New
entrypoint/runner branches may need additional tests for 100% branch coverage.

## Coordination

This DNS-only integration is deliberately temporary at the entrypoint. When
the HTTP/TLS/output teammate merges their work, the shared CLI dispatcher must
run all requested groups and use the real `internal/output` implementation.
The reusable `audit.DNSRunner` satisfies the existing `audit.DNSAuditor`
interface and can be called from that final orchestrator.
