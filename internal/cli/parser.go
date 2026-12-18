// Package cli parses command-line options and domain-file input. It never uses the network.
package cli

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"

	"exposure-audit/internal/domain"
	"exposure-audit/internal/model"
)

const HelpText = `Usage:
  exposure-audit [-verbose] [-checks <GROUP>] [-severity <LEVEL>] [-timeout <SECONDS>]
                 [-resolver <IP>] [-file <FILE>] [Domain [Domain...]]
  exposure-audit -help | -?

Options:
  -h[elp], -?           Show help (takes precedence over other arguments)
  -v[erbose]           Show evidence and equivalent verification commands
  -c[hecks] GROUP      DNS, TLS, HTTP, ALL (default ALL)
  -s[everity] LEVEL    WARN or FAIL (default: display all results)
  -t[imeout] SECONDS   Integer 1..60 (default 5), per network operation
  -r[esolver] IP       IPv4 or IPv6 resolver address (default 1.1.1.1)
  -f[ile] FILE         Read one domain per line, before command-line domains
`

// Parse validates everything, including any domain file, before network I/O.
// The second return value signals that help should be printed and exit code 0 returned.
func Parse(args []string) (model.Config, bool, error) {
	cfg := model.Config{
		Checks:         model.ChecksAll,
		Severity:       model.SeverityAll,
		TimeoutSeconds: 5,
		Resolver:       "1.1.1.1",
	}

	// Help overrides malformed options, bad domains, and missing input.
	for _, arg := range args {
		if resolveOption(arg) == "help" {
			return cfg, true, nil
		}
	}

	seen := make(map[string]bool)
	var positional []string
	optionsMode := true

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if !optionsMode || !strings.HasPrefix(arg, "-") {
			optionsMode = false
			positional = append(positional, arg)
			continue
		}

		name := resolveOption(arg)
		if name == "" {
			return cfg, false, optionError("Unknown option given")
		}
		if seen[name] {
			return cfg, false, optionError("Too many " + name + " options given")
		}
		seen[name] = true
		if name == "verbose" {
			cfg.Verbose = true
			continue
		}
		if i+1 == len(args) || resolveOption(args[i+1]) != "" {
			return cfg, false, optionError(missingValueMessage(name))
		}
		i++
		value := args[i]
		// Help and verbose are handled earlier; file is the only remaining
		// option that stores a string directly without further validation.
		if name == "file" {
			cfg.InputFile = value
			continue
		}
		switch name {
		case "checks":
			group, ok := matchArgument(value, "DNS", "TLS", "HTTP", "ALL")
			if !ok {
				return cfg, false, optionError("Invalid checks option given")
			}
			cfg.Checks = model.CheckGroup(group)
		case "severity":
			level, ok := matchArgument(value, "WARN", "FAIL")
			if !ok {
				return cfg, false, optionError("Invalid severity given")
			}
			cfg.Severity = model.SeverityFilter(level)
		case "timeout":
			n, err := strconv.Atoi(value)
			if err != nil || n < 1 || n > 60 {
				return cfg, false, optionError("Invalid timeout given")
			}
			cfg.TimeoutSeconds = n
		default:
			// The only remaining option is resolver.
			if net.ParseIP(value) == nil {
				return cfg, false, optionError("Invalid resolver given")
			}
			cfg.Resolver = value
		}
	}

	var fromFile []string
	if seen["file"] {
		var err error
		fromFile, err = readDomainFile(cfg.InputFile)
		if err != nil {
			return cfg, false, err
		}
	}

	unique := map[string]bool{}
	for _, name := range fromFile {
		if !unique[name] {
			cfg.Domains = append(cfg.Domains, name)
			unique[name] = true
		}
	}
	for _, arg := range positional {
		name, valid := domain.Normalize(arg)
		if !valid {
			return cfg, false, fmt.Errorf("Invalid domain given: %s", arg)
		}
		if !unique[name] {
			cfg.Domains = append(cfg.Domains, name)
			unique[name] = true
		}
	}
	if len(cfg.Domains) == 0 {
		return cfg, false, fmt.Errorf("No domain given")
	}
	return cfg, false, nil
}

// resolveOption recognizes unique prefixes as specified, e.g. -t, -ti, -timeout.
// Unknown words are not silently accepted as abbreviations.
func resolveOption(arg string) string {
	if arg == "-?" {
		return "help"
	}
	if !strings.HasPrefix(arg, "-") || len(arg) < 2 {
		return ""
	}
	name := strings.TrimPrefix(arg, "-")
	for _, option := range []string{"help", "verbose", "checks", "severity", "timeout", "resolver", "file"} {
		if strings.HasPrefix(option, name) {
			return option
		}
	}
	return ""
}

// matchArgument accepts an option argument or a unique prefix of it, without
// case (e.g. "d" for DNS). The accepted words of each option begin with
// different letters, so any non-empty prefix is unique.
func matchArgument(value string, accepted ...string) (string, bool) {
	upper := strings.ToUpper(value)
	if upper == "" {
		return "", false
	}
	for _, word := range accepted {
		if strings.HasPrefix(word, upper) {
			return word, true
		}
	}
	return "", false
}

func missingValueMessage(option string) string {
	switch option {
	case "checks":
		return "No checks given"
	case "severity":
		return "No severity given"
	case "timeout":
		return "No number given"
	case "resolver":
		return "No resolver given"
	case "file":
		return "No file given"
	default:
		return "Unknown option given"
	}
}

func optionError(detail string) error {
	return fmt.Errorf("Option arguments are incorrect: %s", detail)
}

func readDomainFile(path string) ([]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("Input file could not be read")
	}
	defer file.Close()
	return readDomainLines(file)
}

// readDomainLines accepts an io.Reader so an actual read failure can be
// deterministically tested without relying on OS-specific files or devices.
func readDomainLines(source io.Reader) ([]string, error) {
	var names []string
	reader := bufio.NewReader(source)
	for line := 1; ; line++ {
		// Scanner has an implicit maximum token length. The specification does
		// not impose that limit: any overlong domain is an invalid-domain
		// error with its actual line number, not a file-read error.
		raw, readErr := reader.ReadString('\n')
		if readErr != nil && readErr != io.EOF {
			return nil, fmt.Errorf("Input file could not be read")
		}
		if raw != "" {
			original := strings.TrimSpace(raw)
			if original != "" && !strings.HasPrefix(original, "#") {
				name, valid := domain.Normalize(original)
				if !valid {
					return nil, fmt.Errorf("Invalid domain given: %s (line %d)", original, line)
				}
				names = append(names, name)
			}
		}
		if readErr == io.EOF {
			break
		}
	}
	return names, nil
}
