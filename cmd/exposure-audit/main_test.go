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

func TestRunWithPreservesNonDNSPlaceholder(t *testing.T) {
	for _, group := range []string{"HTTP", "ALL"} {
		var out, errOut bytes.Buffer
		code := runWith([]string{"-checks", group, "example.org"}, &out, &errOut, func(model.Config) (audit.DNSAuditor, error) {
			t.Fatalf("DNS runner should not be used for %s", group)
			return nil, nil
		})
		if code != 1 || !strings.Contains(errOut.String(), "Not implemented yet") || out.Len() != 0 {
			t.Fatalf("%s: code=%d stdout=%q stderr=%q", group, code, out.String(), errOut.String())
		}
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
