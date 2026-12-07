package main

import (
	"fmt"
	"io"
	"os"

	"exposure-audit/internal/audit"
	"exposure-audit/internal/cli"
	"exposure-audit/internal/model"
)

func main() {
	os.Exit(run())
}

func run() int {
	return runWith(os.Args[1:], os.Stdout, os.Stderr, func(cfg model.Config) (audit.DNSAuditor, error) {
		return audit.NewDNSRunner(cfg)
	})
}

// runWith keeps entrypoint behavior testable without public DNS requests.
// DNS and TLS are dispatched; HTTP/ALL wait for the HTTP module.
func runWith(args []string, out, errOut io.Writer, makeDNSRunner dnsRunnerFactory) int {
	cfg, help, err := cli.Parse(args)
	if help {
		fmt.Fprint(out, cli.HelpText)
		return 0
	}
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}
	switch cfg.Checks {
	case model.ChecksDNS:
		return runDNSMode(cfg, out, errOut, makeDNSRunner)
	case model.ChecksTLS:
		return runTLSMode(cfg, out, errOut, makeDNSRunner)
	}

	// Do not falsely represent a DNS-only scan as the full 17-rule audit.
	fmt.Fprintf(errOut, "Not implemented yet: TLS/HTTP integration for %v\n", cfg.Domains)
	return 1
}
