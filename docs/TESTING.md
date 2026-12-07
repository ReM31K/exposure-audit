# Testing and Verification

The project is part of a Software Verification and Validation course. **Branch coverage**, not only statement coverage, is an important acceptance criterion for the white-box assignment.

## 1. Run the tests

From the repository root in PowerShell:

```powershell
go test -count=1 ./...
go vet ./...
```

Use `-count=1` to avoid cached test results when recording evidence.

For statement coverage (a different metric):

```powershell
go test -cover ./...
```

Optional race testing may require a working C toolchain and supported `CGO_ENABLED` configuration on Windows:

```powershell
go test -race ./...
```

## 2. Measure branch coverage

The project used [`github.com/rillig/gobco`](https://github.com/rillig/gobco), which supports `-branch`. Install the version used during development:

```powershell
go install github.com/rillig/gobco@v1.3.4
```

Run it separately from each Go package directory:

```powershell
Push-Location internal/cli
& "$(go env GOPATH)\bin\gobco.exe" -branch
Pop-Location

Push-Location internal/domain
& "$(go env GOPATH)\bin\gobco.exe" -branch
Pop-Location

Push-Location internal/dns
& "$(go env GOPATH)\bin\gobco.exe" -branch
Pop-Location

Push-Location internal/tls
& "$(go env GOPATH)\bin\gobco.exe" -branch
Pop-Location

Push-Location internal/audit
& "$(go env GOPATH)\bin\gobco.exe" -branch
Pop-Location

Push-Location cmd/exposure-audit
& "$(go env GOPATH)\bin\gobco.exe" -branch
Pop-Location
```

A successful `go test` run does **not** by itself prove a required branch-coverage threshold. Keep the actual `gobco` output as evidence.

## 3. Reported branch-coverage results

During development, the following package-level results were reported from a Windows workstation after the DNS integration and the additional branch tests:

| Package | Covered branches | Reported coverage |
| --- | ---: | ---: |
| `internal/cli` | 78 / 78 | 100% |
| `internal/domain` | 10 / 10 | 100% |
| `internal/dns` | 146 / 146 | 100% |
| `internal/tls` | 66 / 66 | 100% |
| `internal/audit` | 2 / 2 | 100% |
| `cmd/exposure-audit` | 46 / 46 | 100% |
| **Total of measured packages** | **348 / 348** | **100%** |

These values are a **recorded milestone**, not a guarantee about future commits. Re-run every command on the final merged revision and update this table when TLS/HTTP and their tests arrive. The shared `internal/model` package contains data types and currently has no tests; it is not included in this branch count.

**Coverage limitation:** Even 100% measured branch coverage does not prove that the program is defect-free or fully compliant with the specification. Review assertions, boundary cases, and observed outcomes as well.

## 4. Testing approach

The DNS test suite does not require public DNS to be available: query responses and error conditions are supplied through mock/fake dependencies. Covered scenarios include:

- CLI valid/invalid options, uniqueness, help precedence, domain-file handling and input boundaries.
- Domain validation and normalization.
- A/AAAA selection, empty responses, NXDOMAIN, DNS server errors and timeouts.
- UDP request handling and TCP retry when the UDP response is truncated.
- SPF, DMARC, CAA, DNSSEC, NS, and CNAME result categories.
- CNAME loops, missing targets and the eight-hop boundary.
- Output filtering, verbose evidence and verification commands, summaries, and exit codes.

For class-level and system-level test cases required in the university submission, maintain a separate **white-box report** with test IDs, inputs, expected outcomes, actual outcomes, evidence, coverage and defect/fix history. This file is a developer-facing test guide, not that report.

## 5. Manual DNS and TLS smoke tests

From the repository root:

```powershell
go run ./cmd/exposure-audit -checks DNS -verbose example.org
go run ./cmd/exposure-audit -checks DNS google.com
go run ./cmd/exposure-audit -checks DNS -severity WARN example.org
```

These exercise the **currently implemented DNS mode**. DNS records can change, so do not hardcode a domain's exact expected PASS/WARN results into an automated regression test that depends on public DNS.

Check output shape and invariants: six ordered rule IDs, one summary for each domain, verbose evidence only when requested, and filtering that does not alter summary counts. Note that `go run` may print an additional `exit status 1` for a failing scan.

TLS mode:

```powershell
go run ./cmd/exposure-audit -checks TLS -verbose example.org
go run ./cmd/exposure-audit -checks TLS -severity FAIL example.org
go run ./cmd/exposure-audit -checks TLS -resolver 192.0.2.1 -timeout 1 example.org
```

Compare the first with `openssl s_client -connect example.org:443 -servername example.org` (the `verify:` line). The third uses an unreachable resolver: expect `[SKIP] TLS-01 Timeout after 1 s`, three more SKIP lines and exit status `0`. To confirm TLS-03 by hand, recent OpenSSL builds refuse TLS 1.0/1.1 on the client side ("no protocols available"); add `-cipher 'DEFAULT@SECLEVEL=0'` to the `-tls1` / `-tls1_1` commands so the server's answer is what you observe.

## 6. Pre-merge checklist

- [ ] `go test -count=1 ./...` passes.
- [ ] `go vet ./...` reports no issues.
- [ ] Re-run branch coverage for every changed package and save results.
- [ ] Test malformed input and intended exit codes.
- [ ] Check that no existing CLI or DNS behavior regressed.
- [ ] Confirm any new TLS/HTTP integration preserves the shared interfaces and dependency semantics.
- [ ] If this is the final assignment submission, store supporting screenshots/logs and the defect/fault-injection evidence in the course deliverable.

## 7. Current integration boundary

The present `main.go` supports `-checks DNS` and `-checks TLS`; the HTTP and `ALL` modes are not implemented end-to-end yet. Therefore, a green test suite is **not** evidence that the final complete 17-rule executable is ready. Test those paths after the HTTP module is merged.
