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
		// The specification requires A and AAAA resolution before the rules.
		// A/AAAA failure must not prevent independent DNS checks from running.
		_, _ = runner.Resolve(ctx, domainName, cfg)
		if printDomain(out, cfg, domainName, runner.Audit(ctx, domainName, cfg)) {
			anyFail = true
		}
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
