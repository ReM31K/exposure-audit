# Exposure Audit

A command-line DNS, TLS, and HTTP security audit project written in Go for the **Software Verification and Validation** course.

> **Current implementation status:** The CLI, domain validation, DNS transport, and six DNS checks are implemented and integrated. The TLS, HTTP, and combined `ALL` execution paths are **not yet integrated** in `main` at the time this documentation was prepared. This is a work-in-progress university project, not a production security scanner.

## What works today

- Parse and validate command-line options and domain names before network activity.
- Read domains from a file, ignore blank lines and `#` comments, normalize and deduplicate names.
- Query a configurable DNS resolver (default `1.1.1.1`) over UDP; retry over TCP when a UDP reply is truncated.
- Resolve A and AAAA records, preferring the first usable IPv4 address over IPv6.
- Run all six DNS checks and print a per-domain summary.
- Filter displayed results by severity without altering the summary or exit status.
- Print evidence and suggested verification commands in verbose mode; the application does **not** execute `dig`, `openssl`, or `curl`.

### DNS rules

| Rule | Purpose | Possible statuses |
| --- | --- | --- |
| DNS-01 | SPF TXT record configuration | PASS / WARN / FAIL / SKIP |
| DNS-02 | DMARC TXT policy | PASS / WARN / FAIL / SKIP |
| DNS-03 | CAA records, including parent-name lookup | PASS / WARN / SKIP |
| DNS-04 | DNSSEC: zone DS record and authenticated-data (AD) flag | PASS / WARN / SKIP |
| DNS-05 | Number of distinct authoritative NS names for the zone | PASS / WARN / SKIP |
| DNS-06 | CNAME chain, loops, NXDOMAIN targets, and eight-hop limit | PASS / FAIL / SKIP |

Status semantics: **PASS** means the check meets its rule, **WARN** signals a non-failing issue, **FAIL** signals a failing rule, and **SKIP** means the check could not be evaluated because of a relevant technical problem. The original Group 09 specification remains authoritative for exact rule behavior.

## Requirements

- Go: use a version compatible with the project's `go.mod` and dependencies.
- Network access to the selected DNS resolver on port 53 for live DNS checks.
- The [`github.com/miekg/dns`](https://github.com/miekg/dns) dependency (resolved by Go modules).

Docker support is planned as part of the team integration; **no Dockerfile is included in the currently reviewed tree**.

## Quick start

From the repository root:

```powershell
go mod download
go test ./...
go run ./cmd/exposure-audit -checks DNS example.org
```

Run multiple domains:

```powershell
go run ./cmd/exposure-audit -checks DNS example.org google.com
```

Show diagnostic evidence and equivalent commands:

```powershell
go run ./cmd/exposure-audit -checks DNS -verbose example.org
```

Filter displayed results (all selected rules are still included in the summary):

```powershell
go run ./cmd/exposure-audit -checks DNS -severity WARN example.org
```

Use a different resolver or timeout:

```powershell
go run ./cmd/exposure-audit -checks DNS -resolver 8.8.8.8 -timeout 10 example.org
```

Read domains from a file (one per line; empty lines and lines beginning with `#` are ignored):

```powershell
go run ./cmd/exposure-audit -checks DNS -file domains.txt
```

Print help:

```powershell
go run ./cmd/exposure-audit -help
```

**Important:** The default `-checks` value is `ALL`, but `ALL`, `TLS`, and `HTTP` currently return a **not implemented** message and a nonzero exit code. Use **`-checks DNS`** until those team modules are connected.

## CLI options

| Option | Meaning | Default |
| --- | --- | --- |
| `-checks` | `DNS`, `TLS`, `HTTP`, or `ALL` | `ALL` (not yet integrated) |
| `-verbose` | Include evidence and verification commands | Off |
| `-severity` | Only display `WARN` and `FAIL`, or only `FAIL` | Display all statuses |
| `-timeout` | Timeout per network operation, 1–60 seconds | `5` |
| `-resolver` | DNS resolver IPv4 or IPv6 address | `1.1.1.1` |
| `-file` | Domain input file | None |
| `-help` or `-?` | Show help | — |

The CLI also supports unambiguous single-dash option prefixes (for example `-c DNS` and `-t 10`). Options must appear before positional domains.

## Output and exit codes

Output is grouped by domain:

```text
== example.org ==
[PASS] DNS-01 ...
[WARN] DNS-03 ...
Summary example.org: 5 PASS, 1 WARN, 0 FAIL, 0 SKIP
```

This is an illustrative format, **not** a promise about current live DNS records.

| Exit code | Meaning |
| --- | --- |
| `0` | Successful invocation; no `FAIL` results (or help displayed) |
| `1` | At least one `FAIL` result, or an execution mode that is not yet integrated |
| `2` | Invalid input or configuration error |

In PowerShell, check the program exit code after a compiled binary with `$LASTEXITCODE`. With `go run`, Go may additionally print `exit status 1` for a program that returned a nonzero exit code.

## Repository structure

```text
cmd/exposure-audit/    CLI executable, DNS mode, output/exit-code handling
internal/cli/         Option parsing and domain-file handling
internal/domain/      Domain name validation and normalization
internal/dns/         DNS resolver and DNS-01 through DNS-06
internal/audit/       Shared interfaces and DNS rule orchestration
internal/model/       Shared configuration, targets, statuses, results

docs/                Architecture, interfaces, and test documentation
go.mod, go.sum        Go module definition and locked dependencies
```

For details, see [Architecture](docs/ARCHITECTURE.md), [Integration Contracts](docs/INTERFACES.md), and [Testing](docs/TESTING.md).

## Project limitations and next work

- Implement and merge the team's TLS and HTTP modules and the final output integration.
- Implement the full `ALL` processing sequence and its dependency behavior.
- Add Docker packaging and perform end-to-end testing against the full Group 09 specification.
- Prepare the course white-box testing evidence and defect/fault-injection record separately from the source-code documentation.

**Source of truth:** `exposure-audit-specification-group-09.pdf` (provided for the course). This README documents the code currently in the repository and does not replace that specification.
