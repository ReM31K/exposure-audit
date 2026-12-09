package main

import (
	"context"
	"fmt"
	"io"

	"exposure-audit/internal/audit"
	"exposure-audit/internal/model"
)

// runAllMode runs the 17 rules for every domain in the order of the Rules
// table: DNS-01..DNS-06, TLS-01..TLS-04, HTTP-01..HTTP-07.
func runAllMode(cfg model.Config, out, errOut io.Writer, newDNSRunner dnsRunnerFactory) int {
	dnsRunner, err := newDNSRunner(cfg)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}
	tlsAuditor, err := newTLSAuditor()
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}
	return runAllWithAuditors(context.Background(), cfg, dnsRunner, tlsAuditor, newHTTPAuditor(), out)
}

func runAllWithAuditors(ctx context.Context, cfg model.Config, dnsRunner audit.DNSAuditor, tlsAuditor audit.TLSAuditor, httpAuditor audit.HTTPAuditor, out io.Writer) int {
	anyFail := false
	for i, domainName := range cfg.Domains {
		if i > 0 {
			fmt.Fprintln(out)
		}
		target, resolveErr := dnsRunner.Resolve(ctx, domainName, cfg)
		results := dnsRunner.Audit(ctx, domainName, cfg)
		state := tlsState(ctx, cfg, tlsAuditor, target, resolveErr)
		results = append(results, tlsAuditor.Audit(ctx, target, cfg, state)...)
		results = append(results, httpAuditor.Audit(ctx, target, cfg, state)...)
		if printDomain(out, cfg, domainName, results) {
			anyFail = true
		}
	}
	if anyFail {
		return 1
	}
	return 0
}
