package cli

import (
	"errors"
	"strings"
	"testing"

	"exposure-audit/internal/model"
)

// failingReader simulates a disk/file I/O error after a file was opened.
type failingReader struct{}

func (failingReader) Read(_ []byte) (int, error) {
	return 0, errors.New("simulated I/O failure")
}

func TestReadDomainLinesIOError(t *testing.T) {
	_, err := readDomainLines(failingReader{})
	if err == nil || err.Error() != "Input file could not be read" {
		t.Fatalf("expected file-read error, got %v", err)
	}
}

func TestReadDomainLinesEOF(t *testing.T) {
	names, err := readDomainLines(strings.NewReader("EXAMPLE.ORG"))
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 1 || names[0] != "example.org" {
		t.Fatalf("unexpected domains: %#v", names)
	}
}

// Option arguments can be shortened to their unique prefixes, without case:
// "-c d" selects DNS and "-s f" selects FAIL.
func TestParseAcceptsOptionArgumentPrefixes(t *testing.T) {
	for _, tc := range []struct {
		args     []string
		checks   model.CheckGroup
		severity model.SeverityFilter
	}{
		{[]string{"-c", "d", "example.org"}, model.ChecksDNS, model.SeverityAll},
		{[]string{"-c", "T", "-s", "w", "example.org"}, model.ChecksTLS, model.SeverityWarn},
		{[]string{"-c", "ht", "-s", "Fa", "example.org"}, model.ChecksHTTP, model.SeverityFail},
		{[]string{"-checks", "a", "example.org"}, model.ChecksAll, model.SeverityAll},
	} {
		cfg, help, err := Parse(tc.args)
		if err != nil || help || cfg.Checks != tc.checks || cfg.Severity != tc.severity {
			t.Errorf("Parse(%q)=(%q,%q,%v,%v), want (%q,%q)", tc.args, cfg.Checks, cfg.Severity, help, err, tc.checks, tc.severity)
		}
	}
}

// An empty option argument is a prefix of every accepted word, so it must not
// select any of them: it is reported as an invalid value.
func TestParseRejectsEmptyOptionArgument(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"-c", "", "example.org"}, "Option arguments are incorrect: Invalid checks option given"},
		{[]string{"-s", "", "example.org"}, "Option arguments are incorrect: Invalid severity given"},
	} {
		_, _, err := Parse(tc.args)
		if err == nil || err.Error() != tc.want {
			t.Errorf("Parse(%q) error %v, want %q", tc.args, err, tc.want)
		}
	}
}
