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
	return runMode(cfg, out, errOut, makeDNSRunner)
}

// runMode sends each check group to its own mode. The parser only accepts
// DNS, TLS, HTTP and ALL, so the default case cannot be reached from the
// command line.
func runMode(cfg model.Config, out, errOut io.Writer, makeDNSRunner dnsRunnerFactory) int {
	switch cfg.Checks {
	case model.ChecksDNS:
		return runDNSMode(cfg, out, errOut, makeDNSRunner)
	case model.ChecksTLS:
		return runTLSMode(cfg, out, errOut, makeDNSRunner)
	case model.ChecksHTTP:
		return runHTTPMode(cfg, out, errOut, makeDNSRunner)
	case model.ChecksAll:
		return runAllMode(cfg, out, errOut, makeDNSRunner)
	default:
		fmt.Fprintf(errOut, "Internal error: unknown checks group %q\n", cfg.Checks)
		return 2
	}
}
