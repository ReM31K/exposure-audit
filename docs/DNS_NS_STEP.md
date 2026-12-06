# DNS-05 — NS record count (Group 09)

## Files

- `internal/dns/ns.go`
- `internal/dns/ns_test.go`

This patch adds two files. It does not replace previous DNS, CLI, TLS, or HTTP sources.

## Requirement

Look up the DNS zone containing the input domain using SOA (the `containingZone` helper from DNS-04), then query NS records **of that zone** using the configured DNS resolver. Compare NS hostnames case-insensitively after removing a trailing dot. At least two distinct names -> `PASS`; fewer -> `WARN`. A DNS resolver error or missing reply -> `SKIP`.

The `verify:` command is `dig @<resolver> NS <zone>` once the zone is discovered. The implementation counts records from the answer section whose owner is the containing zone and ignores unrelated record types, empty NS names, and different zone owners. Evidence lists the normalized unique names in sorted order.

## Dependency

DNS-04 must already be installed, because it defines `containingZone` in `internal/dns/dnssec.go`. This patch uses the existing `Querier` interface (`client.go`) and `model.RuleResult`.

## Install (PowerShell; start at repository root)

```powershell
Test-Path .\go.mod
Expand-Archive -Path "$HOME\Downloads\exposure_audit_dns_ns_step.zip" -DestinationPath "." -Force
Test-Path .\internal\dns\ns.go
Test-Path .\internal\dns\ns_test.go
go test -count=1 ./...
go vet ./...
cd internal/dns
& "$(go env GOPATH)\bin\gobco.exe" -branch
cd ../..
```

Unit tests use an in-memory fake Querier, not public DNS. The DNS-05 rule is not wired to the main command yet. All DNS rules will be wired up during integration.
