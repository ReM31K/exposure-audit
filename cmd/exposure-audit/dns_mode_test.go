package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"exposure-audit/internal/model"
)

type cannedDNSAuditor struct {
	reports         map[string][]model.RuleResult
	resolved        []string
	audited         []string
	resolutionError bool
}

func (a *cannedDNSAuditor) Resolve(_ context.Context, domainName string, _ model.Config) (model.Target, error) {
	a.resolved = append(a.resolved, domainName)
	if a.resolutionError {
		return model.Target{Domain: domainName}, errors.New("test resolution error")
	}
	return model.Target{Domain: domainName}, nil
}

func (a *cannedDNSAuditor) Audit(_ context.Context, domainName string, _ model.Config) []model.RuleResult {
	a.audited = append(a.audited, domainName)
	return a.reports[domainName]
}

func sampleResults() []model.RuleResult {
	return []model.RuleResult{
		{RuleID: "DNS-01", Status: model.Pass, Message: "SPF good", Evidence: "v=spf1 -all", VerifyCommand: "dig @1.1.1.1 TXT example.org"},
		{RuleID: "DNS-02", Status: model.Fail, Message: "DMARC missing", VerifyCommand: "dig @1.1.1.1 TXT _dmarc.example.org"},
		{RuleID: "DNS-03", Status: model.Warn, Message: "CAA missing", VerifyCommand: "dig @1.1.1.1 CAA example.org"},
		{RuleID: "DNS-04", Status: model.Skip, Message: "SOA timed out", VerifyCommand: "dig @1.1.1.1 +dnssec A example.org"},
		{RuleID: "DNS-05", Status: model.Pass, Message: "NS good", VerifyCommand: "dig @1.1.1.1 NS example.org"},
		{RuleID: "DNS-06", Status: model.Pass, Message: "CNAME good", VerifyCommand: "dig @1.1.1.1 CNAME example.org"},
	}
}

func TestDNSOutputAndExitCode(t *testing.T) {
	cfg := model.Config{Domains: []string{"example.org"}}
	a := &cannedDNSAuditor{reports: map[string][]model.RuleResult{"example.org": sampleResults()}}
	var out bytes.Buffer
	if code := runDNSWithAuditor(context.Background(), cfg, a, &out); code != 1 {
		t.Errorf("exit code=%d; want 1 due to FAIL", code)
	}
	text := out.String()
	for _, part := range []string{
		"== example.org ==", "[PASS] DNS-01 SPF good", "[FAIL] DNS-02 DMARC missing",
		"[WARN] DNS-03 CAA missing", "[SKIP] DNS-04 SOA timed out",
		"Summary example.org: 3 PASS, 1 WARN, 1 FAIL, 1 SKIP",
	} {
		if !strings.Contains(text, part) {
			t.Errorf("output missing %q:\n%s", part, text)
		}
	}
	if len(a.resolved) != 1 || len(a.audited) != 1 || a.resolved[0] != "example.org" {
		t.Errorf("unexpected calls: resolved=%v audited=%v", a.resolved, a.audited)
	}
}

func TestDNSSeverityWarnFiltersOnlyVisibleLines(t *testing.T) {
	cfg := model.Config{Domains: []string{"example.org"}, Severity: model.SeverityWarn, Verbose: true}
	a := &cannedDNSAuditor{reports: map[string][]model.RuleResult{"example.org": sampleResults()}}
	var out bytes.Buffer
	if code := runDNSWithAuditor(context.Background(), cfg, a, &out); code != 1 {
		t.Fatalf("code=%d; want 1", code)
	}
	text := out.String()
	if strings.Contains(text, "[PASS]") || strings.Contains(text, "[SKIP]") {
		t.Fatalf("severity WARN included PASS/SKIP:\n%s", text)
	}
	if !strings.Contains(text, "[WARN]") || !strings.Contains(text, "[FAIL]") ||
		!strings.Contains(text, "evidence: (not available)") ||
		!strings.Contains(text, "verify:   dig @1.1.1.1") ||
		!strings.Contains(text, "Summary example.org: 3 PASS, 1 WARN, 1 FAIL, 1 SKIP") {
		t.Fatalf("unexpected output:\n%s", text)
	}
}

func TestDNSSeverityFailAndMultiDomainSuccess(t *testing.T) {
	cfg := model.Config{Domains: []string{"a.example.org", "b.example.org"}, Severity: model.SeverityFail}
	results := []model.RuleResult{
		{RuleID: "DNS-01", Status: model.Warn, Message: "No SPF"},
		{RuleID: "DNS-02", Status: model.Skip, Message: "Timeout"},
		{RuleID: "DNS-03", Status: model.Pass, Message: "CAA exists"},
	}
	a := &cannedDNSAuditor{reports: map[string][]model.RuleResult{
		"a.example.org": results,
		"b.example.org": results,
	}, resolutionError: true}
	var out bytes.Buffer
	if code := runDNSWithAuditor(context.Background(), cfg, a, &out); code != 0 {
		t.Fatalf("code=%d; want 0 (WARN/SKIP allowed)", code)
	}
	text := out.String()
	if strings.Contains(text, "[WARN]") || strings.Contains(text, "[SKIP]") || strings.Contains(text, "[PASS]") {
		t.Fatalf("FAIL filter leaked non-FAIL rules:\n%s", text)
	}
	if !strings.Contains(text, "Summary a.example.org: 1 PASS, 1 WARN, 0 FAIL, 1 SKIP") ||
		!strings.Contains(text, "\n\n== b.example.org ==") {
		t.Fatalf("bad summary/separator:\n%s", text)
	}
	if len(a.resolved) != 2 || len(a.audited) != 2 {
		t.Fatalf("did not audit both domains: resolved %v, audited %v", a.resolved, a.audited)
	}
}

func TestShouldPrintDNS(t *testing.T) {
	tests := []struct {
		status model.Status
		filter model.SeverityFilter
		want   bool
	}{
		{model.Pass, model.SeverityAll, true},
		{model.Skip, model.SeverityAll, true},
		{model.Warn, model.SeverityWarn, true},
		{model.Fail, model.SeverityWarn, true},
		{model.Pass, model.SeverityWarn, false},
		{model.Skip, model.SeverityWarn, false},
		{model.Fail, model.SeverityFail, true},
		{model.Warn, model.SeverityFail, false},
	}
	for _, tt := range tests {
		if got := shouldPrintDNS(tt.status, tt.filter); got != tt.want {
			t.Errorf("shouldPrintDNS(%s, %s) = %t; want %t", tt.status, tt.filter, got, tt.want)
		}
	}
}
