# DNS-06 — CNAME chain (Group 09)

## Files added

- `internal/dns/cname.go`
- `internal/dns/cname_test.go`

This patch adds two Go files and this guide. It does not replace existing DNS, CLI, TLS, HTTP, or model files.

## Rule from the supplied specification

Query CNAME of the input domain and follow the chain for **at most 8 CNAME hops**. A domain without a CNAME is `PASS`; a chain that terminates at a name returning `NXDOMAIN`, contains a loop, or exceeds 8 hops is `FAIL`. A DNS query failure or timeout is `SKIP` because the chain's status cannot be established. If the chain ends at a name with no further CNAME and no NXDOMAIN, the result is `PASS`.

`verify:` is `dig @<resolver> CNAME <domain>`.

The implementation normalizes names for cycle detection, inspects only CNAME records belonging to the current query name, and keeps the traversed chain in `Evidence`. It uses the existing `Querier` interface, so tests do not need public Internet access. The production resolver is still the CLI-selected server.

**Important:** A query returning `NXDOMAIN` at the original domain **without** any CNAME is `PASS` under the literal “No CNAME: PASS” rule; it is `FAIL` if a CNAME was followed or the response contains an initial CNAME that ends in NXDOMAIN.

## Install in PowerShell

Run in the **repository root**, not in `internal/dns`:

```powershell
Test-Path .\go.mod
Expand-Archive -Path "$HOME\Downloads\exposure_audit_dns_cname_step.zip" -DestinationPath "." -Force
Test-Path .\internal\dns\cname.go
Test-Path .\internal\dns\cname_test.go
go test -count=1 ./...
go vet ./...
cd internal/dns
& "$(go env GOPATH)\bin\gobco.exe" -branch
cd ../..
```

The baseline DNS module had **84/84** branches before this patch. Check the real Branch Coverage result after adding DNS-06. Do not assume it is 100% until measured.

## Next: integration

The rule function is `dns.CheckCNAME(ctx, querier, domainName, resolverIP)` and returns `model.RuleResult`. The CLI runner must call all six DNS rules for each requested domain, aggregate PASS/WARN/FAIL/SKIP, and render them using the output module. That integration is a separate step, to be coordinated with TLS/HTTP changes.
