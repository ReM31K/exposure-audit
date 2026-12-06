# DNS-02 — DMARC validation

This update adds **only** `internal/dns/dmarc.go`, `internal/dns/dmarc_test.go`, and this document. It leaves the existing DNS Resolver, SPF, CLI, TLS, HTTP and shared models unchanged.

## Group 09 rule

Request TXT at `_dmarc.<domain>` using the selected resolver. Consider TXT records beginning `v=DMARC1` (concatenate a TXT RR's segmented character strings before parsing).

| DNS result | Status |
| --- | --- |
| DNS query error / timeout / empty resolver response | SKIP |
| NXDOMAIN, no TXT or no DMARC record | FAIL |
| DMARC without `p=` or with invalid `p=` value | FAIL |
| `p=none` | WARN |
| `p=quarantine` or `p=reject` | PASS |
| Multiple DMARC records | FAIL |

**Specification boundary:** Group 09 states the missing/invalid policy rules but does **not explicitly define** multiple DMARC records. We classify multiple DMARC records as FAIL in accordance with the unusable/ambiguous-policy handling of RFC 7489 (and RFC 9989). If the group requires strict interpretation of an alternative rule, confirm it with the original authors.

All rules return `model.RuleResult`, including `Evidence` and the printable command `dig @<resolver> TXT _dmarc.<domain>`. No command is executed by the program.

## Apply from repository root on Windows PowerShell

1. Download `exposure_audit_dns_dmarc_step.zip` into Downloads.
2. From the root containing `go.mod`, run:

```powershell
Test-Path '.\go.mod'
Expand-Archive -Path "$HOME\Downloads\exposure_audit_dns_dmarc_step.zip" -DestinationPath . -Force
go test -count=1 ./...
go vet ./...
cd internal/dns
& "$(go env GOPATH)\bin\gobco.exe" -branch
cd ../..
```

The expected outcome is that unit tests pass; the **actual** branch count is determined by the `gobco` run on the student's machine. The rule is a standalone function, not yet connected to the main CLI. It should be connected during integration with all 6 DNS rules.
