# Exposure Audit — CLI and Domain Review (Group 09)

## Scope and status

This review covers only:
- `internal/cli`: command-line options and domain-file handling;
- `internal/domain`: domain syntax validation and normalization.

It **does not** implement or validate DNS-01–DNS-06, TLS-01–TLS-04, HTTP-01–HTTP-07, network behavior, Docker packaging, or the final output renderer.
The current `cmd/exposure-audit/main.go` still contains the development-only `Not implemented yet` placeholder.

## Contract derived from the supplied specification

1. `-help` or `-?` anywhere overrides other inputs and exits successfully.
2. Other options appear at most once and must precede the first positional domain.
3. Accepted options: `-verbose`, `-checks DNS|TLS|HTTP|ALL`, `-severity WARN|FAIL`, `-timeout 1..60`, `-resolver IPv4|IPv6`, `-file path`; unique prefixes allowed.
4. Option errors terminate with exit code 2 before any network calls.
5. Domain syntax: at least two labels; each 1–63 ASCII letters, digits or hyphens, not starting/ending with a hyphen; total at most 253 characters; optional single trailing dot; case-insensitive normalization.
6. Input file: trim whitespace; ignore blank and `#` comment lines; report first invalid line number; combine **file before CLI**, deduplicate by normalized domain.
7. Omitted domain after processing file and arguments: `No domain given`.

## Tests and input classes

| Condition / branch family | Example(s) | Test suite |
|---|---|---|
| `-help` overrides malformed options or positional input | `-t 0 -?` | `TestHelpOverridesEverything`, `TestHelpOverridesLateAndMalformedInput` |
| Option prefixes and unknown options | `-t`, `-checks`, `-helpful` | `TestDirectOptionResolution`, `TestParseInvalid` |
| Option missing, repeated and invalid values | `-c`, `-c -t`, `-t 0`, `-s PASS` | `TestParseInvalid`, `TestErrorCategoriesAndPrecedence` |
| Group selection | DNS / TLS / HTTP / ALL | `TestAllCheckGroupsAndSeverityFilters` |
| Severity selection | WARN / FAIL / omitted | `TestAllCheckGroupsAndSeverityFilters`, `TestParseValid` |
| Timeout lower / upper / outside bounds | 1, 60, -1, 0, 61, 1.5 | `TestTimeoutBoundariesAndResolverIPFormats`, `TestParseInvalid`, `TestErrorCategoriesAndPrecedence` |
| Resolver address type | IPv4, IPv6, malformed IP | `TestTimeoutBoundariesAndResolverIPFormats`, `TestParseInvalid` |
| First positional stops parsing options | `example.org -verbose` | `TestErrorCategoriesAndPrecedence` |
| Empty/missing/unreadable file and invalid line | blank file, missing path, bad line 2/3 | `TestEmptyFileWithoutArguments`, `TestInvalidFileLine`, `TestInvalidDomainInFilePrecedesCLIValidation`, `TestParseInvalid` |
| File comments, trimming, no final newline | CRLF, `#`, duplicate names | `TestDomainFileTrailingLineAndOrder`, `TestReadFileBeforeArgsAndDeduplicate` |
| Abnormally long invalid file line | >1 MiB label | `TestLongInvalidDomainFileLineIsInputError` |
| Domain valid/invalid label structure | empty label, 63/64-byte label, hyphens | `TestNormalize`, `TestDomainBoundaryAndSyntaxClasses` |
| Overall length boundary | 253 / 254 characters | `TestDomainBoundaryAndSyntaxClasses` |
| Domain normalization and internationalization | uppercase, trailing dot, punycode, non-ASCII | `TestNormalize`, `TestDomainBoundaryAndSyntaxClasses` |

## Defect found and fixed

The initial version of `readDomainFile` used `bufio.Scanner` with a 1 MiB maximum token size. If a line exceeded that bound, the program reported **`Input file could not be read`** instead of the specification-required **`Invalid domain given`** with a line number.

The implementation now reads full lines with `bufio.Reader.ReadString`. An overlong but readable line is validated and reported as an invalid domain with its source line number. Tests verify this regression.

## Run the standard Go tests (PowerShell from project root)

```powershell
go test ./...
go test -cover ./internal/cli ./internal/domain
go vet ./...
```

**Important:** `go test -cover` reports *statement coverage*, not the instructor's required **branch coverage**.

## Measure branch coverage using gobco

`gobco` has a `-branch` mode (added in version 1.3.0). Install a pinned release:

```powershell
go install github.com/rillig/gobco@v1.3.4
```

Then run it separately in each package (the tool is designed to work in a package directory):

```powershell
Push-Location internal/cli
& "$(go env GOPATH)\bin\gobco.exe" -branch
Pop-Location

Push-Location internal/domain
& "$(go env GOPATH)\bin\gobco.exe" -branch
Pop-Location
```

Capture the command output for the assignment. If it reports uncovered branches, add tests for those paths and rerun. Gobco has not been run as part of this package review; compatibility with the team's Go version needs local verification.

Branch coverage of the completed project can only be claimed after DNS/TLS/HTTP, integration, and tests are included.

Reference: https://github.com/rillig/gobco (including its release notes for `-branch`).
