package main

import (
	"context"
	"fmt"
	"io"

	"exposure-audit/internal/audit"
	"exposure-audit/internal/model"
)

// runDNSMode is an incremental integration point. The full runner and output
// package can reuse DNSRunner when TLS/HTTP modules become available.
type dnsRunnerFactory func(cfg model.Config) (audit.DNSAuditor, error)

func runDNSMode(cfg model.Config, out, errOut io.Writer, newRunner dnsRunnerFactory) int {
	runner, err := newRunner(cfg)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}
	return runDNSWithAuditor(context.Background(), cfg, runner, out)
}

func runDNSWithAuditor(ctx context.Context, cfg model.Config, runner audit.DNSAuditor, out io.Writer) int {
	anyFail := false
	for i, domainName := range cfg.Domains {
		if i > 0 {
			fmt.Fprintln(out)
		}
		fmt.Fprintf(out, "== %s ==\n", domainName)

		// The specification requires A and AAAA resolution before the rules.
		// A/AAAA failure must not prevent independent DNS checks from running.
		_, _ = runner.Resolve(ctx, domainName, cfg)
		results := runner.Audit(ctx, domainName, cfg)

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
	}
	if anyFail {
		return 1
	}
	return 0
}

// The -severity option affects visibility, not counts or exit codes.
// WARN displays both WARN and FAIL; SKIP is visible only without a filter.
func shouldPrintDNS(status model.Status, severity model.SeverityFilter) bool {
	switch severity {
	case model.SeverityWarn:
		return status == model.Warn || status == model.Fail
	case model.SeverityFail:
		return status == model.Fail
	default:
		return true
	}
}
