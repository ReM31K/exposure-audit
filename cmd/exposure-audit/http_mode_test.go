package main

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"exposure-audit/internal/audit"
	httpaudit "exposure-audit/internal/http"
	"exposure-audit/internal/model"
	tlsaudit "exposure-audit/internal/tls"
)

// fakeHTTP records the target and TLS state each Audit call received.
type fakeHTTP struct {
	results map[string][]model.RuleResult
	targets []model.Target
	states  []model.TLSState
}

func (f *fakeHTTP) Audit(_ context.Context, target model.Target, _ model.Config, state model.TLSState) []model.RuleResult {
	f.targets = append(f.targets, target)
	f.states = append(f.states, state)
	return f.results[target.Domain]
}

func httpResults(statuses ...model.Status) []model.RuleResult {
	var r []model.RuleResult
	for i, s := range statuses {
		id := []string{"HTTP-01", "HTTP-02", "HTTP-03", "HTTP-04", "HTTP-05", "HTTP-06", "HTTP-07"}[i]
		r = append(r, model.RuleResult{RuleID: id, Status: s, Message: id + " message", VerifyCommand: "curl " + id})
	}
	return r
}

// replaceTLSAndHTTP makes runWith use the given fakes until the test ends.
func replaceTLSAndHTTP(t *testing.T, tls audit.TLSAuditor, http audit.HTTPAuditor) {
	origTLS, origHTTP := newTLSAuditor, newHTTPAuditor
	t.Cleanup(func() { newTLSAuditor, newHTTPAuditor = origTLS, origHTTP })
	newTLSAuditor = func() (audit.TLSAuditor, error) { return tls, nil }
	newHTTPAuditor = func() audit.HTTPAuditor { return http }
}

// timeoutError is a net.Error whose Timeout() is true.
type timeoutError struct{}

func (*timeoutError) Error() string   { return "i/o timeout" }
func (*timeoutError) Timeout() bool   { return true }
func (*timeoutError) Temporary() bool { return true }

func TestHTTPModePrintsOnlyHTTPRules(t *testing.T) {
	cfg := model.Config{Checks: model.ChecksHTTP, Domains: []string{"example.org"}}
	dns := &fakeResolver{answers: map[string]resolution{"example.org": ok("192.0.2.10")}}
	tls := &fakeTLS{}
	http := &fakeHTTP{results: map[string][]model.RuleResult{
		"example.org": httpResults(model.Pass, model.Warn, model.Pass, model.Pass, model.Pass, model.Pass, model.Skip),
	}}

	var out bytes.Buffer
	if code := runHTTPWithAuditors(context.Background(), cfg, dns, tls, http, &out); code != 0 {
		t.Fatalf("exit code = %d, want 0 (WARN and SKIP only)", code)
	}
	want := "== example.org ==\n" +
		"[PASS] HTTP-01 HTTP-01 message\n" +
		"[WARN] HTTP-02 HTTP-02 message\n" +
		"[PASS] HTTP-03 HTTP-03 message\n" +
		"[PASS] HTTP-04 HTTP-04 message\n" +
		"[PASS] HTTP-05 HTTP-05 message\n" +
		"[PASS] HTTP-06 HTTP-06 message\n" +
		"[SKIP] HTTP-07 HTTP-07 message\n" +
		"Summary example.org: 5 PASS, 1 WARN, 0 FAIL, 1 SKIP\n"
	if out.String() != want {
		t.Fatalf("output:\n%s\nwant:\n%s", out.String(), want)
	}
	if dns.audited || len(tls.states) != 0 {
		t.Fatal("DNS and TLS rules must not run in HTTP mode")
	}
	// The handshake is still made: HTTP-02..HTTP-07 depend on it.
	if len(tls.connected) != 1 || len(http.states) != 1 || !http.states[0].HandshakeCompleted {
		t.Fatalf("connected=%+v states=%+v", tls.connected, http.states)
	}
	if http.targets[0].IP != netip.MustParseAddr("192.0.2.10") || http.targets[0].Domain != "example.org" {
		t.Fatalf("HTTP target = %+v", http.targets[0])
	}
}

func TestHTTPModeTwoDomainsAndFailExit(t *testing.T) {
	cfg := model.Config{Checks: model.ChecksHTTP, Domains: []string{"a.example.org", "b.example.org"}}
	dns := &fakeResolver{answers: map[string]resolution{"a.example.org": ok("192.0.2.1"), "b.example.org": ok("192.0.2.2")}}
	http := &fakeHTTP{results: map[string][]model.RuleResult{
		"a.example.org": httpResults(model.Pass, model.Pass, model.Pass, model.Pass, model.Pass, model.Pass, model.Pass),
		"b.example.org": httpResults(model.Fail, model.Pass, model.Pass, model.Pass, model.Pass, model.Pass, model.Pass),
	}}

	var out bytes.Buffer
	if code := runHTTPWithAuditors(context.Background(), cfg, dns, &fakeTLS{}, http, &out); code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	if !strings.Contains(out.String(), "Summary a.example.org: 7 PASS, 0 WARN, 0 FAIL, 0 SKIP\n\n== b.example.org ==") ||
		!strings.Contains(out.String(), "Summary b.example.org: 6 PASS, 0 WARN, 1 FAIL, 0 SKIP") {
		t.Fatalf("bad blocks or separator:\n%s", out.String())
	}
}

func TestHTTPModeResolveTimeoutSkipsConnect(t *testing.T) {
	cfg := model.Config{Checks: model.ChecksHTTP, TimeoutSeconds: 3, Domains: []string{"example.org"}}
	dns := &fakeResolver{answers: map[string]resolution{"example.org": {err: &timeoutError{}}}}
	tls := &fakeTLS{}
	http := &fakeHTTP{}

	runHTTPWithAuditors(context.Background(), cfg, dns, tls, http, &bytes.Buffer{})
	if len(tls.connected) != 0 {
		t.Fatal("Connect must not be called when resolution timed out")
	}
	if len(http.states) != 1 || http.states[0].HandshakeCompleted || !http.states[0].TimedOut {
		t.Fatalf("HTTP state = %+v", http.states)
	}
}

func TestRunHTTPModeFactoryErrors(t *testing.T) {
	var out, errOut bytes.Buffer
	code := runHTTPMode(model.Config{}, &out, &errOut, func(model.Config) (audit.DNSAuditor, error) {
		return nil, errors.New("fake DNS constructor failure")
	})
	if code != 2 || !strings.Contains(errOut.String(), "fake DNS constructor failure") || out.Len() != 0 {
		t.Fatalf("DNS: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}

	orig := newTLSAuditor
	t.Cleanup(func() { newTLSAuditor = orig })
	newTLSAuditor = func() (audit.TLSAuditor, error) { return nil, errors.New("fake TLS constructor failure") }
	errOut.Reset()
	code = runHTTPMode(model.Config{}, &out, &errOut, func(model.Config) (audit.DNSAuditor, error) {
		return &cannedDNSAuditor{}, nil
	})
	if code != 2 || !strings.Contains(errOut.String(), "fake TLS constructor failure") || out.Len() != 0 {
		t.Fatalf("TLS: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
}

func TestDefaultHTTPAuditor(t *testing.T) {
	if _, ok := newHTTPAuditor().(*httpaudit.Auditor); !ok {
		t.Fatal("default HTTP auditor must be *http.Auditor")
	}
	if !tlsaudit.IsTimeout(&timeoutError{}) {
		t.Fatal("timeoutError must count as a timeout")
	}
}
