# DNS-03 — CAA records (Group 09)

This patch adds `internal/dns/caa.go` and `internal/dns/caa_test.go`. It does not replace existing DNS Resolver, SPF, DMARC, CLI, or team members' files.

## Required behavior

For domain `www.api.example.org`, query these names in sequence using `-resolver`:

1. `www.api.example.org` (CAA)
2. `api.example.org` (CAA), if the first did not return CAA
3. `example.org` (CAA), if the second did not return CAA

Do **not** query `org` (the top-level domain). A CAA record at the first queried name with records ends the search.

| Condition | DNS-03 status |
| --- | --- |
| At least one CAA RR at domain or a searched parent | PASS |
| None anywhere in the specified search | WARN |
| DNS query timeout, error, or nil response at any needed level | SKIP |

`NXDOMAIN` and `NOERROR` without CAA are treated as no CAA for that level. Unrelated TXT or other answer RRs do not count as CAA. Multiple CAA records are allowed. The output includes `model.RuleResult` fields, including evidence and `dig @<resolver> CAA <domain>` for verbose verification. The program does not execute `dig`.

**Specification distinction:** The Group 09 specification says to exclude the *top-level domain* from the ancestor search. RFC 8659 describes a somewhat broader search up to (but excluding) the DNS root, potentially including the TLD; we follow the provided project specification rather than silently changing the required test oracle. This check is only for CAA *presence*, not a complete certificate-issuance authorization audit.

## Apply on Windows PowerShell

Run all commands from the repository root (the folder containing `go.mod`), NOT from `internal/dns`:

```powershell
Test-Path '.\go.mod'
Test-Path "$HOME\Downloads\exposure_audit_dns_caa_step.zip"
Expand-Archive -Path "$HOME\Downloads\exposure_audit_dns_caa_step.zip" -DestinationPath '.' -Force
go test -count=1 ./...
go vet ./...
cd internal/dns
& "$(go env GOPATH)\bin\gobco.exe" -branch
cd ../..
```

The actual branch coverage needs to be checked on the student's machine with their installed real `github.com/miekg/dns` dependency and `gobco`. The code is not yet attached to the main execution pipeline; integration follows after DNS-04 through DNS-06 are implemented.
