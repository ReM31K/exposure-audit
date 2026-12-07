package main

import (
	"context"
	"fmt"
	"io"

	"exposure-audit/internal/audit"
	"exposure-audit/internal/model"
	tlsaudit "exposure-audit/internal/tls"
)

type tlsAuditorFactory func() (audit.TLSAuditor, error)

// newTLSAuditor is a package variable so tests can replace it without
// changing runWith's signature.
var newTLSAuditor tlsAuditorFactory = func() (audit.TLSAuditor, error) {
	return tlsaudit.NewAuditor()
}

// runTLSMode runs TLS-01..TLS-04 for every domain. The DNS runner is used
// only to resolve the address (step 4); DNS rules are not run.
func runTLSMode(cfg model.Config, out, errOut io.Writer, newDNSRunner dnsRunnerFactory) int {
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
	return runTLSWithAuditors(context.Background(), cfg, dnsRunner, tlsAuditor, out)
}

func runTLSWithAuditors(ctx context.Context, cfg model.Config, dnsRunner audit.DNSAuditor, tlsAuditor audit.TLSAuditor, out io.Writer) int {
	anyFail := false
	for i, domainName := range cfg.Domains {
		if i > 0 {
			fmt.Fprintln(out)
		}
		target, resolveErr := dnsRunner.Resolve(ctx, domainName, cfg)
		state := tlsState(ctx, cfg, tlsAuditor, target, resolveErr)
		if printDomain(out, cfg, domainName, tlsAuditor.Audit(ctx, target, cfg, state)) {
			anyFail = true
		}
	}
	if anyFail {
		return 1
	}
	return 0
}

// tlsState skips the handshake only when resolution timed out without an
// address: the TLS rules are then SKIP. Without an address for any other
// reason, Connect reports "No IP address available" (TLS-01 FAIL).
func tlsState(ctx context.Context, cfg model.Config, tlsAuditor audit.TLSAuditor, target model.Target, resolveErr error) model.TLSState {
	if !target.IP.IsValid() && tlsaudit.IsTimeout(resolveErr) {
		return model.TLSState{TimedOut: true, FailureReason: "DNS resolution failed: " + resolveErr.Error()}
	}
	return tlsAuditor.Connect(ctx, target, cfg)
}
