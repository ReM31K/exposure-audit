# DNS Resolver — installation and verification

This patch implements only the DNS transport and A/AAAA address selection.
DNS-01..DNS-06, the audit integration, and the final output are separate stages.
It does **not** overwrite the existing CLI code or `main.go`.

## Requirements from Group 09 specification

- Use the selected DNS resolver IP, port 53, not the operating system resolver.
- Query A and AAAA; select first A, otherwise first AAAA.
- Query over UDP and repeat over TCP only on truncated UDP responses.
- Apply `-timeout` to each network operation.
- Keep NXDOMAIN and NOERROR/NODATA distinct from resolver errors.
- Support EDNS0 DNSSEC DO and retain response AD for DNS-04.

## Installation (PowerShell, from repository root)

```powershell
# First check for local changes; preserve changes in existing files.
git status

# Unzip the patch into the repo root, after downloading it into Downloads.
Expand-Archive -Path "$HOME\Downloads\exposure_audit_dns_resolver_patch.zip" -DestinationPath "." -Force

# Pin the DNS dependency. This adds/updates go.mod and go.sum.
go get github.com/miekg/dns@v1.1.68

go test ./...
go test -race ./...  # optional, requires compatible C toolchain on Windows
go vet ./...

# Verify branch coverage for DNS, then return to the repo root.
Push-Location internal/dns
& "$(go env GOPATH)\bin\gobco.exe" -branch
Pop-Location
```

`go run ./cmd/exposure-audit example.org` will still print the placeholder
`Not implemented yet` until the audit runner is connected.

## Future interface

```go
client, err := dns.NewClient(cfg)
if err != nil { /* handle invalid config */ }

selected, err := client.Resolve(ctx, "example.org")
// selected.IP is the first A address, or first AAAA, or invalid if no address.

answer, err := client.Query(ctx, "example.org", mdns.TypeTXT, false)
// answer.Rcode and answer.Answer are used by DNS-01.
// With requestDNSSEC=true the EDNS0 DO bit is set for DNS-04.
```

- Rule implementations will accept the `dns.Querier` interface, allowing
  fully deterministic unit tests without live public DNS queries.
- An empty IP plus nil error means valid NXDOMAIN or NODATA response.
- SERVFAIL/REFUSED/timeout are errors and should lead the affected rules to SKIP.
- If A fails but AAAA returns a valid address, that address is still usable.
- If A returns an address but AAAA fails, IPv4 remains usable.

## Note on dependency version

`github.com/miekg/dns@v1.1.68` is deliberately pinned as a compatible v1
release rather than blindly selecting a newer release that may raise the Go
minimum version. The project's current go.mod is `go 1.23.2`.
