# DNS integration — remaining branch coverage

Adds `cmd/exposure-audit/dns_mode_branch_test.go` without changing production files.

New cases:
- A PASS result with nonempty evidence in verbose output.
- An intentionally malformed status emitted by a test double to exercise the false arm of the terminal `case model.Skip` switch comparison. This second case is a coverage-oriented defensive test; production rule functions only return PASS, WARN, FAIL or SKIP.

From the `exposure-audit` repository root:

```powershell
go test -count=1 ./...
go vet ./...
cd cmd/exposure-audit
& "$(go env GOPATH)\bin\gobco.exe" -branch
cd ../..
```

Expected branch count in this package: 30/30, provided production code is unchanged from the prior integration patch. Confirm the result on your machine.

Finally test the real CLI (which uses network DNS):

```powershell
go run ./cmd/exposure-audit -checks DNS -verbose example.org
```

Check that six rule lines and a summary are printed. Actual PASS/WARN/FAIL/SKIP statuses depend on live DNS responses.
