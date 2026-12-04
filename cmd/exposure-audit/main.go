package main

import (
	"fmt"
	"os"

	"exposure-audit/internal/cli"
)

func main() {
	os.Exit(run())
}

func run() int {
	cfg, help, err := cli.Parse(os.Args[1:])
	if help {
		fmt.Print(cli.HelpText)
		return 0
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}

	// Deliberate development-only placeholder. The real DNS/TLS/HTTP runner
	// must replace this block before release.
	fmt.Fprintf(os.Stderr, "Not implemented yet: network audit for %v\n", cfg.Domains)
	return 1
}
