# Exposure Audit — CLI Branch Coverage Patch

This patch contains:
- `internal/cli/parser.go` — moves the file option check to a reachable condition and extracts `readDomainLines(io.Reader)` so read failures are testable.
- `internal/cli/parser_branch_test.go` — tests a simulated read failure and a final line ending in EOF.

It does not modify go.mod, main.go, DNS/TLS/HTTP, or existing tests.

From the project root on Windows PowerShell:

```powershell
git status
Expand-Archive -Path "$HOME\Downloads\exposure_audit_branch_patch.zip" -DestinationPath "." -Force
go test ./...
go test -cover ./internal/cli ./internal/domain
Push-Location internal/cli
& "$(go env GOPATH)\bin\gobco.exe" -branch
Pop-Location
```

Expected: all ordinary Go tests pass. Branch coverage must be verified on your own machine with gobco; it was not run in the archive-building environment.
