package cli

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"exposure-audit/internal/model"
)

// Tests here supplement parser_test.go from the initial team starter.
// Each expected result is derived from the supplied exposure-audit specification.
func TestAllCheckGroupsAndSeverityFilters(t *testing.T) {
	for _, test := range []struct {
		name     string
		args     []string
		checks   model.CheckGroup
		severity model.SeverityFilter
	}{
		{"DNS with WARN", []string{"-c", "DNS", "-s", "warn", "example.org"}, model.ChecksDNS, model.SeverityWarn},
		{"TLS with FAIL", []string{"-checks", "tls", "-severity", "FAIL", "example.org"}, model.ChecksTLS, model.SeverityFail},
		{"HTTP with WARN", []string{"-checks", "hTtP", "-s", "WARN", "example.org"}, model.ChecksHTTP, model.SeverityWarn},
		{"ALL explicitly", []string{"-checks", "all", "example.org"}, model.ChecksAll, model.SeverityAll},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg, help, err := Parse(test.args)
			if err != nil || help || cfg.Checks != test.checks || cfg.Severity != test.severity {
				t.Fatalf("Parse(%q) = cfg=%+v, help=%v, err=%v", test.args, cfg, help, err)
			}
		})
	}
}

func TestTimeoutBoundariesAndResolverIPFormats(t *testing.T) {
	for _, test := range []struct {
		name     string
		args     []string
		timeout  int
		resolver string
	}{
		{"minimum timeout IPv4", []string{"-timeout", "1", "-resolver", "8.8.8.8", "example.org"}, 1, "8.8.8.8"},
		{"maximum timeout IPv6", []string{"-t", "60", "-r", "2001:4860:4860::8888", "example.org"}, 60, "2001:4860:4860::8888"},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg, help, err := Parse(test.args)
			if err != nil || help || cfg.TimeoutSeconds != test.timeout || cfg.Resolver != test.resolver {
				t.Fatalf("Parse(%q) = cfg=%+v, help=%v, err=%v", test.args, cfg, help, err)
			}
		})
	}
}

func TestErrorCategoriesAndPrecedence(t *testing.T) {
	for _, test := range []struct {
		name string
		args []string
		want string
	}{
		{"zero timeout", []string{"-t", "0", "example.org"}, "Option arguments are incorrect: Invalid timeout given"},
		{"negative timeout", []string{"-t", "-1", "example.org"}, "Option arguments are incorrect: Invalid timeout given"},
		{"fractional timeout", []string{"-t", "1.5", "example.org"}, "Option arguments are incorrect: Invalid timeout given"},
		{"invalid IPv4 resolver", []string{"-r", "127.0.0.999", "example.org"}, "Option arguments are incorrect: Invalid resolver given"},
		{"duplicate severity", []string{"-s", "warn", "-severity", "fail", "example.org"}, "Option arguments are incorrect: Too many severity options given"},
		{"option after domain", []string{"example.org", "-verbose"}, "Invalid domain given: -verbose"},
		{"missing checks with another option", []string{"-c", "-t", "5", "example.org"}, "Option arguments are incorrect: No checks given"},
		{"first command line error", []string{"-r", "wrong-ip", "-t", "0", "example.org"}, "Option arguments are incorrect: Invalid resolver given"},
		{"no domains", []string{}, "No domain given"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, help, err := Parse(test.args)
			if help || err == nil || err.Error() != test.want {
				t.Fatalf("Parse(%q) => help=%v err=%v; want %q", test.args, help, err, test.want)
			}
		})
	}
}

func TestHelpOverridesLateAndMalformedInput(t *testing.T) {
	for _, args := range [][]string{
		{"bad-domain", "-h"},
		{"-t", "0", "-?"},
		{"-f", "missing-file.txt", "-help"},
	} {
		_, help, err := Parse(args)
		if !help || err != nil {
			t.Fatalf("Parse(%q) should display help, got help=%v err=%v", args, help, err)
		}
	}
}

func TestDomainFileTrailingLineAndOrder(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "domains.txt")
	// Intentionally no final newline, including comments and whitespace.
	data := "  # comment\r\n\r\n FIRST.EXAMPLE. \r\nsecond.example\r\nfirst.example"
	if err := os.WriteFile(filename, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, help, err := Parse([]string{"-file", filename, "THIRD.EXAMPLE", "second.example"})
	if err != nil || help {
		t.Fatalf("unexpected result: help=%v err=%v", help, err)
	}
	if want := []string{"first.example", "second.example", "third.example"}; !reflect.DeepEqual(cfg.Domains, want) {
		t.Fatalf("got domains %v, want %v", cfg.Domains, want)
	}
}

func TestLongInvalidDomainFileLineIsInputError(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "domains.txt")
	// Beyond bufio.Scanner's default and the starter's 1 MiB maximum.
	// Must be 'Invalid domain given' with a line number per specification.
	veryLong := strings.Repeat("a", 1024*1024+1)
	if err := os.WriteFile(filename, []byte(veryLong), 0600); err != nil {
		t.Fatal(err)
	}
	_, help, err := Parse([]string{"-f", filename})
	if help || err == nil || !strings.HasPrefix(err.Error(), "Invalid domain given:") || !strings.HasSuffix(err.Error(), "(line 1)") {
		t.Fatalf("long invalid domain line: help=%v, err type/message unexpected", help)
	}
}

func TestInvalidDomainInFilePrecedesCLIValidation(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "domains.txt")
	if err := os.WriteFile(filename, []byte("valid.example\nbad/path\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_, _, err := Parse([]string{"-f", filename, "invalid"})
	if err == nil || !strings.Contains(err.Error(), "(line 2)") {
		t.Fatalf("expected the first invalid file line, got: %v", err)
	}
}

func TestDirectOptionResolution(t *testing.T) {
	for _, test := range []struct{ input, want string }{
		{"-?", "help"}, {"-h", "help"}, {"-hel", "help"},
		{"-v", "verbose"}, {"-c", "checks"}, {"-s", "severity"},
		{"-t", "timeout"}, {"-r", "resolver"}, {"-f", "file"},
		{"-helpful", ""}, {"--help", ""}, {"-", ""}, {"example.org", ""},
	} {
		if got := resolveOption(test.input); got != test.want {
			t.Errorf("resolveOption(%q) = %q; want %q", test.input, got, test.want)
		}
	}
}

func TestMissingValueMessages(t *testing.T) {
	for _, test := range []struct{ name, want string }{
		{"checks", "No checks given"}, {"severity", "No severity given"},
		{"timeout", "No number given"}, {"resolver", "No resolver given"},
		{"file", "No file given"}, {"unknown", "Unknown option given"},
	} {
		if got := missingValueMessage(test.name); got != test.want {
			t.Errorf("missingValueMessage(%q) = %q; want %q", test.name, got, test.want)
		}
	}
}
