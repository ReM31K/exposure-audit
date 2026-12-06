# DNS Resolver — branch coverage supplement

This patch adds a deterministic unit test for the three paths that were
uncovered after running `gobco -branch` on `internal/dns`:

- `client.go:128`: An A record has no usable IPv4 payload (`To4() == nil`).
- `client.go:141`: A record in the AAAA answer section is not an AAAA record.
- `client.go:145`: An AAAA record has a missing or IPv4-mapped address.

It adds **only** `internal/dns/client_branch_test.go` and this document.
Existing implementation, tests, module dependencies and other teammates' work
are not overwritten.

## Run (PowerShell from project root)

```powershell
Expand-Archive -Path "$HOME\Downloads\exposure_audit_dns_branch_patch.zip" -DestinationPath "." -Force

go test ./...
go vet ./...

Push-Location internal/dns
& "$(go env GOPATH)\bin\gobco.exe" -branch
Pop-Location
```

Expected improvement from the earlier **35/38** report: all three missing
conditions should now be executed both ways. Confirm the actual percentage
from `gobco`, because it instruments the currently installed source.

These are deliberately synthesized DNS replies to exercise defensive branches;
they do not prove external DNS/network connectivity or the full DNS-01..DNS-06
rule behavior. Avoid modifying `client.go` solely to inflate branch coverage.
