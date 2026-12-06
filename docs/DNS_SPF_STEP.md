# DNS Resolver Branch Tests + DNS-01 (SPF)

## What the ZIP contains

- `internal/dns/client_branch_test.go`: deterministic coverage test for the last 3 DNS Resolver branches (previously delivered separately; included here so installing that previous ZIP is not necessary).
- `internal/dns/spf.go`: DNS-01 SPF rule, using the existing `Querier` interface and `model.RuleResult`.
- `internal/dns/spf_test.go`: deterministic tests for PASS/WARN/FAIL/SKIP, malformed/non-SPF records, split TXT records, unqualified `all`, `+all`, multiple records, NXDOMAIN and resolver errors.

This patch **does not** replace `internal/dns/client.go`, `go.mod`, CLI, or teammates' files. It does **not** wire DNS-01 into the CLI yet; that happens when DNS-01..DNS-06 and the audit runner are integrated.

## Apply from repository root (PowerShell)

```powershell
Test-Path "$HOME\Downloads\exposure_audit_dns_spf_step.zip"
Expand-Archive -Path "$HOME\Downloads\exposure_audit_dns_spf_step.zip" -DestinationPath "." -Force
go test ./...
go vet ./...
cd internal/dns
& "$(go env GOPATH)\bin\gobco.exe" -branch
cd ../..
```

Expected: all tests pass, and the DNS branch percentage increases (target 100% including DNS-01). Confirm with your actual `gobco` output.

## Rule definition (Group 09)

- Query TXT at the domain using selected DNS resolver.
- 0 TXT values beginning `v=spf1`: WARN.
- More than one SPF value: FAIL.
- Exactly one SPF with `+all` or unqualified `all` mechanism: FAIL.
- Exactly one SPF without those mechanisms: PASS.
- Resolver error/timeout: SKIP; NXDOMAIN/no TXT is valid and produces WARN.

## Implementation notes

A DNS TXT resource record may contain more than one character string; pieces are concatenated without inserting spaces, and each resource record counts as one SPF record. The verbose `verify:` command is returned as data, never executed. This function is tested in isolation and is not part of the end-to-end CLI output yet.
