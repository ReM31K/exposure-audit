# Exposure Audit — starter patch for existing repository

This zip adds common models and an initial fully tested CLI/domain-validation implementation. It does NOT implement any network auditing yet.

Before merging this into `ReM31K/exposure-audit`, create a working Git branch (e.g. `feature/cli-dns`). Extract files into the root of your existing local project. The patch intentionally replaces the previously blank `internal/cli/parser.go`, `internal/cli/parser_test.go` and the starter `cmd/exposure-audit/main.go`; inspect and back up those three files if you have edited them independently.

Do NOT replace your existing `go.mod` or `.gitignore`; neither is included in this archive. Module imports assume your `go.mod` says `module exposure-audit`.

From the root directory run:

```powershell
go fmt ./...
go test ./...
go run ./cmd/exposure-audit -help
go run ./cmd/exposure-audit -timeout 0 example.org
go run ./cmd/exposure-audit example.org
```

Expected: all tests pass, help prints, timeout 0 gives input error / exit 2, valid domain gives explicit development-only `Not implemented yet` / exit 1.

Next step: review `docs/INTERFACES.md` with the other two developers and begin DNS/TLS/HTTP implementations in separate branches.
