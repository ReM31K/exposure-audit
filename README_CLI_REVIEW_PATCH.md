# CLI Review Patch — Installation

This patch is intended for the existing `exposure-audit` Go project originally created from `exposure_audit_go_starter.zip`.

## Contents

- `internal/cli/parser.go` — bug fix in reading long domain-file lines;
- `internal/cli/parser_additional_test.go` — extra CLI and domain-file tests;
- `internal/domain/validator_additional_test.go` — more domain boundary and syntax tests;
- `docs/CLI_REVIEW_AND_BRANCH_TESTING.md` — input classes, tests, and branch-coverage instructions.

It does not replace `go.mod`, `.gitignore`, `main.go`, or shared model interfaces.

## PowerShell in VS Code

From the `exposure-audit` root folder, with no pending edits you need to preserve:

```powershell
Expand-Archive -Path "$HOME\Downloads\exposure_audit_cli_review_patch.zip" -DestinationPath "." -Force
go test ./...
go test -cover ./internal/cli ./internal/domain
go vet ./...
```

The existing main program still reports `Not implemented yet` for a valid audit request: this patch only completes the first planned review/testing stage.

Once tested, use your `feature/cli-dns` branch and create a Pull Request as usual.
