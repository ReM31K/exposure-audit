package cli

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"exposure-audit/internal/model"
)

func TestParseValid(t *testing.T) {
	cases := []struct {
		name     string
		args     []string
		checks   model.CheckGroup
		severity model.SeverityFilter
		timeout  int
		resolver string
		domains  []string
		verbose  bool
	}{
		{"defaults", []string{"example.org"}, "ALL", "", 5, "1.1.1.1", []string{"example.org"}, false},
		{"prefixes and order", []string{"-v", "-c", "dns", "-s", "warn", "-t", "60", "-r", "::1", "EXAMPLE.ORG."}, "DNS", "WARN", 60, "::1", []string{"example.org"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, help, err := Parse(tc.args)
			if err != nil || help {
				t.Fatalf("Parse(%v): help=%v err=%v", tc.args, help, err)
			}
			if cfg.Checks != tc.checks || cfg.Severity != tc.severity || cfg.TimeoutSeconds != tc.timeout || cfg.Resolver != tc.resolver || cfg.Verbose != tc.verbose || !reflect.DeepEqual(cfg.Domains, tc.domains) {
				t.Fatalf("unexpected config: %+v", cfg)
			}
		})
	}
}

func TestHelpOverridesEverything(t *testing.T) {
	for _, args := range [][]string{{"-help"}, {"-?"}, {"broken", "-h"}, {"-timeout", "999", "-hel"}, {"-unknown", "-help"}} {
		_, help, err := Parse(args)
		if !help || err != nil {
			t.Fatalf("Parse(%v): help=%v err=%v", args, help, err)
		}
	}
}

func TestParseInvalid(t *testing.T) {
	cases := []struct {
		args     []string
		contains string
	}{
		{nil, "No domain given"},
		{[]string{"-z", "example.org"}, "Unknown option given"},
		{[]string{"-v", "-verbose", "example.org"}, "Too many verbose options given"},
		{[]string{"-c", "-checks", "DNS", "example.org"}, "No checks given"},
		{[]string{"-c"}, "No checks given"},
		{[]string{"-c", "INVALID", "example.org"}, "Invalid checks option given"},
		{[]string{"-s"}, "No severity given"},
		{[]string{"-s", "PASS", "example.org"}, "Invalid severity given"},
		{[]string{"-t"}, "No number given"},
		{[]string{"-t", "0", "example.org"}, "Invalid timeout given"},
		{[]string{"-t", "61", "example.org"}, "Invalid timeout given"},
		{[]string{"-t", "abc", "example.org"}, "Invalid timeout given"},
		{[]string{"-r"}, "No resolver given"},
		{[]string{"-r", "not-ip", "example.org"}, "Invalid resolver given"},
		{[]string{"-f"}, "No file given"},
		{[]string{"-f", "/not/a/real/file.txt"}, "Input file could not be read"},
		{[]string{"-t", "5", "-timeout", "3", "example.org"}, "Too many timeout options given"},
		{[]string{"-r", "1.1.1.1", "-resolver", "8.8.8.8", "example.org"}, "Too many resolver options given"},
		{[]string{"-f", "one.txt", "-file", "two.txt", "example.org"}, "Too many file options given"},
		{[]string{"-c", "dns", "-c", "tls", "example.org"}, "Too many checks options given"},
		{[]string{"-s", "warn", "-s", "fail", "example.org"}, "Too many severity options given"},
		{[]string{"example.org", "-c", "dns"}, "Invalid domain given"},
		{[]string{"invalid"}, "Invalid domain given"},
	}
	for _, tc := range cases {
		_, help, err := Parse(tc.args)
		if help || err == nil || !strings.Contains(err.Error(), tc.contains) {
			t.Errorf("Parse(%v): help=%v err=%v, want %q", tc.args, help, err, tc.contains)
		}
	}
}

func TestReadFileBeforeArgsAndDeduplicate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "domains.txt")
	content := " # comments\n\nEXAMPLE.ORG.\nsub.example.org\nexample.org\n"
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, help, err := Parse([]string{"-file", path, "SUB.EXAMPLE.ORG", "new.example.org"})
	if help || err != nil {
		t.Fatalf("help=%v err=%v", help, err)
	}
	want := []string{"example.org", "sub.example.org", "new.example.org"}
	if !reflect.DeepEqual(cfg.Domains, want) {
		t.Fatalf("got domains %v, want %v", cfg.Domains, want)
	}
}

func TestInvalidFileLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "domains.txt")
	if err := os.WriteFile(path, []byte("valid.org\n#comment\nwrong///\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_, _, err := Parse([]string{"-f", path, "example.org"})
	if err == nil || !strings.Contains(err.Error(), "line 3") {
		t.Fatalf("want file error on line 3; got %v", err)
	}
}

func TestEmptyFileWithoutArguments(t *testing.T) {
	path := filepath.Join(t.TempDir(), "domains.txt")
	if err := os.WriteFile(path, []byte(" # comment\n\n"), 0600); err != nil {
		t.Fatal(err)
	}
	_, _, err := Parse([]string{"-f", path})
	if err == nil || err.Error() != "No domain given" {
		t.Fatalf("want No domain given; got %v", err)
	}
}
