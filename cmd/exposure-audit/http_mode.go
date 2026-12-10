package main

import (
	"context"
	"fmt"
	"io"

	"exposure-audit/internal/audit"
	httpaudit "exposure-audit/internal/http"
	"exposure-audit/internal/model"
)

type httpAuditorFactory func() audit.HTTPAuditor

// newHTTPAuditor is a package variable so tests can replace it without
// changing runWith's signature.
var newHTTPAuditor httpAuditorFactory = func() audit.HTTPAuditor {
	return httpaudit.NewAuditor()
}

// runHTTPMode runs HTTP-01..HTTP-07 for every domain. The DNS runner is used
// only to resolve the address (step 4) and the TLS auditor only for the
// handshake that HTTP-02..HTTP-07 depend on; DNS and TLS rules are not run.
func runHTTPMode(cfg model.Config, out, errOut io.Writer, newDNSRunner dnsRunnerFactory) int {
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
	return runHTTPWithAuditors(context.Background(), cfg, dnsRunner, tlsAuditor, newHTTPAuditor(), out)
}

func runHTTPWithAuditors(ctx context.Context, cfg model.Config, dnsRunner audit.DNSAuditor, tlsAuditor audit.TLSAuditor, httpAuditor audit.HTTPAuditor, out io.Writer) int {
	anyFail := false
	for i, domainName := range cfg.Domains {
		if i > 0 {
			fmt.Fprintln(out)
		}
		target, resolveErr := dnsRunner.Resolve(ctx, domainName, cfg)
		state := tlsState(ctx, cfg, tlsAuditor, target, resolveErr)
		if printDomain(out, cfg, domainName, httpAuditor.Audit(ctx, target, cfg, state)) {
			anyFail = true
		}
	}
	if anyFail {
		return 1
	}
	return 0
}
