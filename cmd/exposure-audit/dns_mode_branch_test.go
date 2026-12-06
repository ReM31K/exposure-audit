package main

import (
    "bytes"
    "context"
    "strings"
    "testing"

    "exposure-audit/internal/model"
)

// A nonempty evidence string must be preserved in verbose mode, rather than
// replaced with the fallback text used for missing evidence.
func TestDNSModeVerbosePreservesEvidence(t *testing.T) {
    const domainName = "example.org"
    cfg := model.Config{Domains: []string{domainName}, Verbose: true}
    runner := &cannedDNSAuditor{reports: map[string][]model.RuleResult{
        domainName: {{
            RuleID:        "DNS-01",
            Status:        model.Pass,
            Message:       "SPF policy found",
            Evidence:      "v=spf1 -all",
            VerifyCommand: "dig @1.1.1.1 TXT example.org",
        }},
    }}

    var out bytes.Buffer
    if code := runDNSWithAuditor(context.Background(), cfg, runner, &out); code != 0 {
        t.Fatalf("exit code = %d, want 0", code)
    }
    got := out.String()
    if !strings.Contains(got, "evidence: v=spf1 -all") {
        t.Fatalf("nonempty evidence was not printed:\n%s", got)
    }
    if strings.Contains(got, "evidence: (not available)") {
        t.Fatalf("nonempty evidence was replaced by fallback:\n%s", got)
    }
}

// A malformed result from a test double is deliberately used to exercise
// the otherwise unreachable false path of the final `case model.Skip`.
// Real checkers are expected to return only PASS/WARN/FAIL/SKIP.
func TestDNSModeUnexpectedStatusIsNotCountedAsSkip(t *testing.T) {
    const domainName = "example.org"
    cfg := model.Config{Domains: []string{domainName}, Severity: model.SeverityFail}
    runner := &cannedDNSAuditor{reports: map[string][]model.RuleResult{
        domainName: {{
            RuleID:  "DNS-X",
            Status:  model.Status("UNEXPECTED"),
            Message: "test-only invalid status",
        }},
    }}

    var out bytes.Buffer
    if code := runDNSWithAuditor(context.Background(), cfg, runner, &out); code != 0 {
        t.Fatalf("exit code = %d, want 0", code)
    }
    got := out.String()
    if !strings.Contains(got, "Summary example.org: 0 PASS, 0 WARN, 0 FAIL, 0 SKIP") {
        t.Fatalf("unrecognized status incorrectly counted:\n%s", got)
    }
    if strings.Contains(got, "[UNEXPECTED]") {
        t.Fatalf("severity FAIL should not print an unrecognized status:\n%s", got)
    }
}
