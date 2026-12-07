package main

import (
	"fmt"
	"io"

	"exposure-audit/internal/model"
)

// printDomain prints one domain block: header, the results allowed by
// -severity (with evidence and verify lines when -verbose), and a summary that
// counts every result. It reports whether any rule failed. Every group uses it
// so DNS and TLS output share one format.
func printDomain(out io.Writer, cfg model.Config, domainName string, results []model.RuleResult) bool {
	fmt.Fprintf(out, "== %s ==\n", domainName)

	anyFail := false
	var pass, warn, fail, skip int
	for _, result := range results {
		switch result.Status {
		case model.Pass:
			pass++
		case model.Warn:
			warn++
		case model.Fail:
			fail++
			anyFail = true
		case model.Skip:
			skip++
		}

		if !shouldPrintDNS(result.Status, cfg.Severity) {
			continue
		}
		fmt.Fprintf(out, "[%s] %s %s\n", result.Status, result.RuleID, result.Message)
		if cfg.Verbose {
			evidence := result.Evidence
			if evidence == "" {
				evidence = "(not available)"
			}
			fmt.Fprintf(out, "       evidence: %s\n", evidence)
			fmt.Fprintf(out, "       verify:   %s\n", result.VerifyCommand)
		}
	}
	fmt.Fprintf(out, "Summary %s: %d PASS, %d WARN, %d FAIL, %d SKIP\n", domainName, pass, warn, fail, skip)
	return anyFail
}
