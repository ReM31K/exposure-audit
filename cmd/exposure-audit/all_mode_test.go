package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"exposure-audit/internal/audit"
	"exposure-audit/internal/model"
)

func TestAllModeRunsDNSThenTLSThenHTTP(t *testing.T) {
	cfg := model.Config{Checks: model.ChecksAll, Domains: []string{"example.org"}}
	dns := &cannedDNSAuditor{reports: map[string][]model.RuleResult{"example.org": sampleResults()}}
	tls := &fakeTLS{results: map[string][]model.RuleResult{"example.org": tlsResults(model.Pass, model.Warn, model.Pass, model.Pass)}}
	http := &fakeHTTP{results: map[string][]model.RuleResult{
		"example.org": httpResults(model.Pass, model.Pass, model.Warn, model.Pass, model.Pass, model.Pass, model.Pass),
	}}

	var out bytes.Buffer
	if code := runAllWithAuditors(context.Background(), cfg, dns, tls, http, &out); code != 1 {
		t.Fatalf("exit code = %d, want 1 (DNS-02 FAIL)", code)
	}
	text := out.String()

	var ids []string
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "[") {
			ids = append(ids, strings.Fields(line)[1])
		}
	}
	wantIDs := "DNS-01 DNS-02 DNS-03 DNS-04 DNS-05 DNS-06 TLS-01 TLS-02 TLS-03 TLS-04 HTTP-01 HTTP-02 HTTP-03 HTTP-04 HTTP-05 HTTP-06 HTTP-07"
	if got := strings.Join(ids, " "); got != wantIDs {
		t.Fatalf("rule order:\n%s\nwant:\n%s", got, wantIDs)
	}
	// 3+3+6 PASS, 1+1+1 WARN, 1 FAIL, 1 SKIP = 17 rules.
	if !strings.HasSuffix(text, "Summary example.org: 12 PASS, 3 WARN, 1 FAIL, 1 SKIP\n") {
		t.Fatalf("unexpected summary:\n%s", text)
	}
	// One resolution and one handshake per domain, shared by TLS and HTTP.
	if len(dns.resolved) != 1 || len(dns.audited) != 1 || len(tls.connected) != 1 || len(tls.states) != 1 || len(http.states) != 1 {
		t.Fatalf("resolved=%v audited=%v connected=%v", dns.resolved, dns.audited, tls.connected)
	}
}

func TestAllModeTwoDomainsSeverityAndExitCode(t *testing.T) {
	cfg := model.Config{Checks: model.ChecksAll, Severity: model.SeverityWarn, Domains: []string{"a.example.org", "b.example.org"}}
	dns := &cannedDNSAuditor{}
	tls := &fakeTLS{results: map[string][]model.RuleResult{
		"a.example.org": tlsResults(model.Pass, model.Pass, model.Pass, model.Pass),
		"b.example.org": tlsResults(model.Pass, model.Pass, model.Pass, model.Pass),
	}}
	http := &fakeHTTP{results: map[string][]model.RuleResult{
		"a.example.org": httpResults(model.Pass, model.Warn, model.Pass, model.Pass, model.Pass, model.Pass, model.Skip),
		"b.example.org": httpResults(model.Fail, model.Pass, model.Pass, model.Pass, model.Pass, model.Pass, model.Pass),
	}}

	var out bytes.Buffer
	if code := runAllWithAuditors(context.Background(), cfg, dns, tls, http, &out); code != 1 {
		t.Fatalf("exit code = %d, want 1 (HTTP-01 FAIL on b)", code)
	}
	want := "== a.example.org ==\n" +
		"[WARN] HTTP-02 HTTP-02 message\n" +
		"Summary a.example.org: 9 PASS, 1 WARN, 0 FAIL, 1 SKIP\n" +
		"\n" +
		"== b.example.org ==\n" +
		"[FAIL] HTTP-01 HTTP-01 message\n" +
		"Summary b.example.org: 10 PASS, 0 WARN, 1 FAIL, 0 SKIP\n"
	if out.String() != want {
		t.Fatalf("output:\n%s\nwant:\n%s", out.String(), want)
	}
}

func TestAllModeNoFailExitsZero(t *testing.T) {
	cfg := model.Config{Checks: model.ChecksAll, Domains: []string{"example.org"}}
	tls := &fakeTLS{results: map[string][]model.RuleResult{"example.org": tlsResults(model.Pass, model.Warn, model.Pass, model.Pass)}}
	http := &fakeHTTP{results: map[string][]model.RuleResult{
		"example.org": httpResults(model.Pass, model.Warn, model.Pass, model.Pass, model.Pass, model.Pass, model.Skip),
	}}
	if code := runAllWithAuditors(context.Background(), cfg, &cannedDNSAuditor{}, tls, http, &bytes.Buffer{}); code != 0 {
		t.Fatalf("exit code = %d, want 0 (WARN and SKIP only)", code)
	}
}

func TestRunAllModeFactoryErrors(t *testing.T) {
	var out, errOut bytes.Buffer
	code := runAllMode(model.Config{}, &out, &errOut, func(model.Config) (audit.DNSAuditor, error) {
		return nil, errors.New("fake DNS constructor failure")
	})
	if code != 2 || !strings.Contains(errOut.String(), "fake DNS constructor failure") || out.Len() != 0 {
		t.Fatalf("DNS: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}

	orig := newTLSAuditor
	t.Cleanup(func() { newTLSAuditor = orig })
	newTLSAuditor = func() (audit.TLSAuditor, error) { return nil, errors.New("fake TLS constructor failure") }
	errOut.Reset()
	code = runAllMode(model.Config{}, &out, &errOut, func(model.Config) (audit.DNSAuditor, error) {
		return &cannedDNSAuditor{}, nil
	})
	if code != 2 || !strings.Contains(errOut.String(), "fake TLS constructor failure") || out.Len() != 0 {
		t.Fatalf("TLS: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
}
