package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"exposure-audit/internal/audit"
	"exposure-audit/internal/model"
)

func TestRunWithHelpOverridesMalformedInput(t *testing.T) {
	var out, errOut bytes.Buffer
	factoryCalled := false
	code := runWith([]string{"-t", "0", "-help"}, &out, &errOut, func(model.Config) (audit.DNSAuditor, error) {
		factoryCalled = true
		return nil, errors.New("should not create runner")
	})
	if code != 0 || !strings.Contains(out.String(), "Usage:") || errOut.Len() > 0 || factoryCalled {
		t.Fatalf("unexpected result code=%d stdout=%q stderr=%q factoryCalled=%v", code, out.String(), errOut.String(), factoryCalled)
	}
}

func TestRunWithRejectsInvalidInputBeforeNetwork(t *testing.T) {
	var out, errOut bytes.Buffer
	code := runWith([]string{"-t", "0", "example.org"}, &out, &errOut, func(model.Config) (audit.DNSAuditor, error) {
		t.Fatal("DNS runner created for invalid input")
		return nil, nil
	})
	if code != 2 || !strings.Contains(errOut.String(), "Invalid timeout") || out.Len() != 0 {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
}

func TestRunWithHTTPAndAllDispatch(t *testing.T) {
	tests := []struct {
		args    []string
		checks  model.CheckGroup
		summary string
	}{
		{[]string{"-checks", "HTTP", "example.org"}, model.ChecksHTTP, "Summary example.org: 7 PASS, 0 WARN, 0 FAIL, 0 SKIP"},
		{[]string{"example.org"}, model.ChecksAll, "Summary example.org: 12 PASS, 0 WARN, 0 FAIL, 0 SKIP"}, // ALL is the default
	}
	for _, tt := range tests {
		replaceTLSAndHTTP(t, &fakeTLS{results: map[string][]model.RuleResult{"example.org": tlsResults(model.Pass, model.Pass, model.Pass, model.Pass)}},
			&fakeHTTP{results: map[string][]model.RuleResult{"example.org": httpResults(model.Pass, model.Pass, model.Pass, model.Pass, model.Pass, model.Pass, model.Pass)}})

		var out, errOut bytes.Buffer
		code := runWith(tt.args, &out, &errOut, func(cfg model.Config) (audit.DNSAuditor, error) {
			if cfg.Checks != tt.checks {
				t.Fatalf("wrong config: %+v", cfg)
			}
			return &cannedDNSAuditor{reports: map[string][]model.RuleResult{"example.org": {{RuleID: "DNS-01", Status: model.Pass, Message: "OK"}}}}, nil
		})
		if code != 0 || errOut.Len() != 0 || !strings.Contains(out.String(), tt.summary) || strings.Contains(out.String(), "Not implemented") {
			t.Fatalf("%s: code=%d stdout=%q stderr=%q", tt.checks, code, out.String(), errOut.String())
		}
	}
}

func TestRunModeUnknownGroupIsInternalError(t *testing.T) {
	var out, errOut bytes.Buffer
	code := runMode(model.Config{Checks: "BOGUS"}, &out, &errOut, func(model.Config) (audit.DNSAuditor, error) {
		t.Fatal("no runner may be created for an unknown group")
		return nil, nil
	})
	if code != 2 || out.Len() != 0 || !strings.Contains(errOut.String(), `Internal error: unknown checks group "BOGUS"`) {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
}

func TestRunWithTLSDispatch(t *testing.T) {
	tls := &fakeTLS{results: map[string][]model.RuleResult{"example.org": tlsResults(model.Pass, model.Pass, model.Pass, model.Pass)}}
	orig := newTLSAuditor
	t.Cleanup(func() { newTLSAuditor = orig })
	newTLSAuditor = func() (audit.TLSAuditor, error) { return tls, nil }

	var out, errOut bytes.Buffer
	code := runWith([]string{"-checks", "TLS", "-timeout", "7", "example.org"}, &out, &errOut, func(cfg model.Config) (audit.DNSAuditor, error) {
		if cfg.Checks != model.ChecksTLS || cfg.TimeoutSeconds != 7 {
			t.Fatalf("wrong config: %+v", cfg)
		}
		return &fakeResolver{answers: map[string]resolution{"example.org": ok("192.0.2.10")}}, nil
	})
	if code != 0 || errOut.Len() != 0 || !strings.Contains(out.String(), "[PASS] TLS-04 TLS-04 message") ||
		!strings.Contains(out.String(), "Summary example.org: 4 PASS, 0 WARN, 0 FAIL, 0 SKIP") {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
}

func TestRunWithDNSAndFactoryError(t *testing.T) {
	var out, errOut bytes.Buffer
	code := runWith([]string{"-checks", "DNS", "example.org"}, &out, &errOut, func(model.Config) (audit.DNSAuditor, error) {
		return nil, errors.New("fake DNS constructor failure")
	})
	if code != 2 || !strings.Contains(errOut.String(), "fake DNS constructor failure") {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
}

func TestRunWithDNSDispatch(t *testing.T) {
	var out, errOut bytes.Buffer
	a := &cannedDNSAuditor{reports: map[string][]model.RuleResult{
		"example.org": {{RuleID: "DNS-01", Status: model.Pass, Message: "OK"}},
	}}
	code := runWith([]string{"-checks", "DNS", "example.org"}, &out, &errOut, func(cfg model.Config) (audit.DNSAuditor, error) {
		if cfg.Resolver != "1.1.1.1" || cfg.Checks != model.ChecksDNS {
			t.Fatalf("wrong config: %+v", cfg)
		}
		return a, nil
	})
	if code != 0 || !strings.Contains(out.String(), "[PASS] DNS-01 OK") || errOut.Len() != 0 {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
}
