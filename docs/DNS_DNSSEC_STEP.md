# DNS-04 — DNSSEC (Group 09)

Files added:

- `internal/dns/dnssec.go`
- `internal/dns/dnssec_test.go`

This addition does not replace existing DNS, CLI, TLS, or HTTP files.

## Required behavior

DNS-04 finds the zone containing the input domain with SOA queries. It queries
DS at that zone, and queries A at the requested domain with EDNS0 DO enabled.
PASS requires at least one DS record and the AD flag on the A response.
Otherwise WARN. DNS resolver failure or a missing response means SKIP.

The `AD` bit means **the selected recursive resolver reports that the response
was authenticated**. This implementation deliberately does not implement its
own cryptographic DNSSEC validator: that is outside the assignment's spec.

## Run (from the repository root)

```powershell
Test-Path .\go.mod
Expand-Archive -Path "$HOME\Downloads\exposure_audit_dns_dnssec_step.zip" -DestinationPath "." -Force
Test-Path .\internal\dns\dnssec.go
Test-Path .\internal\dns\dnssec_test.go
go test -count=1 ./...
go vet ./...
cd internal/dns
& "$(go env GOPATH)\bin\gobco.exe" -branch
cd ../..
```

Do **not** extract the ZIP while your terminal is inside `internal/dns`.
The included tests use a fake Querier; no live DNS lookups are needed.

These functions will be connected to the main CLI once the other DNS rules
are implemented and merged. The rule-level unit tests are not end-to-end CLI
integration tests.
