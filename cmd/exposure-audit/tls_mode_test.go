package main

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"

	"exposure-audit/internal/audit"
	"exposure-audit/internal/model"
	tlsaudit "exposure-audit/internal/tls"
)

type resolution struct {
	ip  string // empty: no address
	err error
}

// fakeResolver returns canned resolutions and records that DNS rules are
// never run in TLS mode.
type fakeResolver struct {
	answers map[string]resolution
	audited bool
}

func (r *fakeResolver) Resolve(_ context.Context, domainName string, _ model.Config) (model.Target, error) {
	a := r.answers[domainName]
	target := model.Target{Domain: domainName}
	if a.ip != "" {
		target.IP = netip.MustParseAddr(a.ip)
	}
	return target, a.err
}

func (r *fakeResolver) Audit(context.Context, string, model.Config) []model.RuleResult {
	r.audited = true
	return nil
}

// fakeTLS records Connect calls and the state given to Audit.
type fakeTLS struct {
	results   map[string][]model.RuleResult
	connected []model.Target
	states    []model.TLSState
}

func (f *fakeTLS) Connect(_ context.Context, target model.Target, _ model.Config) model.TLSState {
	f.connected = append(f.connected, target)
	return model.TLSState{HandshakeCompleted: true}
}

func (f *fakeTLS) Audit(_ context.Context, target model.Target, _ model.Config, state model.TLSState) []model.RuleResult {
	f.states = append(f.states, state)
	return f.results[target.Domain]
}

func tlsResults(statuses ...model.Status) []model.RuleResult {
	var r []model.RuleResult
	for i, s := range statuses {
		id := []string{"TLS-01", "TLS-02", "TLS-03", "TLS-04"}[i]
		r = append(r, model.RuleResult{RuleID: id, Status: s, Message: id + " message", VerifyCommand: "openssl " + id})
	}
	return r
}

func ok(ip string) resolution { return resolution{ip: ip} }

func TestTLSModeSingleDomain(t *testing.T) {
	cfg := model.Config{Domains: []string{"example.org"}}
	dns := &fakeResolver{answers: map[string]resolution{"example.org": ok("192.0.2.10")}}
	tls := &fakeTLS{results: map[string][]model.RuleResult{"example.org": tlsResults(model.Pass, model.Warn, model.Pass, model.Pass)}}

	var out bytes.Buffer
	if code := runTLSWithAuditors(context.Background(), cfg, dns, tls, &out); code != 0 {
		t.Fatalf("exit code = %d, want 0 (WARN only)", code)
	}
	want := "== example.org ==\n" +
		"[PASS] TLS-01 TLS-01 message\n" +
		"[WARN] TLS-02 TLS-02 message\n" +
		"[PASS] TLS-03 TLS-03 message\n" +
		"[PASS] TLS-04 TLS-04 message\n" +
		"Summary example.org: 3 PASS, 1 WARN, 0 FAIL, 0 SKIP\n"
	if out.String() != want {
		t.Fatalf("output:\n%s\nwant:\n%s", out.String(), want)
	}
	if dns.audited {
		t.Fatal("DNS rules must not run in TLS mode")
	}
	if len(tls.connected) != 1 || tls.connected[0].IP != netip.MustParseAddr("192.0.2.10") || tls.connected[0].Domain != "example.org" {
		t.Fatalf("Connect target = %+v", tls.connected)
	}
}

func TestTLSModeTwoDomainsAndFailExit(t *testing.T) {
	cfg := model.Config{Domains: []string{"a.example.org", "b.example.org"}}
	dns := &fakeResolver{answers: map[string]resolution{"a.example.org": ok("192.0.2.1"), "b.example.org": ok("2001:db8::1")}}
	tls := &fakeTLS{results: map[string][]model.RuleResult{
		"a.example.org": tlsResults(model.Pass, model.Pass, model.Pass, model.Pass),
		"b.example.org": tlsResults(model.Fail, model.Skip, model.Skip, model.Skip),
	}}

	var out bytes.Buffer
	if code := runTLSWithAuditors(context.Background(), cfg, dns, tls, &out); code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	text := out.String()
	if !strings.Contains(text, "Summary a.example.org: 4 PASS, 0 WARN, 0 FAIL, 0 SKIP\n\n== b.example.org ==") ||
		!strings.Contains(text, "Summary b.example.org: 0 PASS, 0 WARN, 1 FAIL, 3 SKIP") {
		t.Fatalf("bad blocks or separator:\n%s", text)
	}
}

func TestTLSModeVerboseAndSeverity(t *testing.T) {
	cfg := model.Config{Domains: []string{"example.org"}, Verbose: true, Severity: model.SeverityFail}
	dns := &fakeResolver{answers: map[string]resolution{"example.org": ok("192.0.2.10")}}
	results := tlsResults(model.Fail, model.Warn, model.Pass, model.Pass)
	results[0].Evidence = "Error: x509: certificate signed by unknown authority"
	tls := &fakeTLS{results: map[string][]model.RuleResult{"example.org": results}}

	var out bytes.Buffer
	runTLSWithAuditors(context.Background(), cfg, dns, tls, &out)
	text := out.String()
	if strings.Contains(text, "[WARN]") || strings.Contains(text, "[PASS]") {
		t.Fatalf("severity FAIL leaked other lines:\n%s", text)
	}
	if !strings.Contains(text, "[FAIL] TLS-01 TLS-01 message\n       evidence: Error: x509") ||
		!strings.Contains(text, "       verify:   openssl TLS-01") ||
		!strings.Contains(text, "Summary example.org: 2 PASS, 1 WARN, 1 FAIL, 0 SKIP") {
		t.Fatalf("unexpected output:\n%s", text)
	}
}

func TestTLSStateUsesAddressDespiteResolveError(t *testing.T) {
	tls := &fakeTLS{}
	target := model.Target{Domain: "example.org", IP: netip.MustParseAddr("192.0.2.10")}
	state := tlsState(context.Background(), model.Config{}, tls, target, context.DeadlineExceeded)
	if !state.HandshakeCompleted || len(tls.connected) != 1 {
		t.Fatalf("an available address must be used: state=%+v connects=%d", state, len(tls.connected))
	}
}

type timeoutNetError struct{}

func (timeoutNetError) Error() string   { return "i/o timeout" }
func (timeoutNetError) Timeout() bool   { return true }
func (timeoutNetError) Temporary() bool { return false }

func TestTLSStateResolveTimeoutSkipsConnect(t *testing.T) {
	for name, err := range map[string]error{
		"deadline":           context.DeadlineExceeded,
		"joined net timeout": errors.Join(errors.New("A query failed"), timeoutNetError{}),
	} {
		tls := &fakeTLS{}
		state := tlsState(context.Background(), model.Config{}, tls, model.Target{Domain: "example.org"}, err)
		if !state.TimedOut || state.HandshakeCompleted || len(tls.connected) != 0 ||
			!strings.HasPrefix(state.FailureReason, "DNS resolution failed: ") {
			t.Errorf("%s: state=%+v connects=%d", name, state, len(tls.connected))
		}
	}
}

func TestTLSStateNoAddressNonTimeoutGoesToConnect(t *testing.T) {
	for name, err := range map[string]error{"no records": nil, "servfail": errors.New("SERVFAIL")} {
		tls := &fakeTLS{}
		tlsState(context.Background(), model.Config{}, tls, model.Target{Domain: "example.org"}, err)
		if len(tls.connected) != 1 {
			t.Errorf("%s: Connect must report the missing address, connects=%d", name, len(tls.connected))
		}
	}
}

// End to end with the real TLS auditor. No address means no dial, so these
// tests never touch the network.
func realTLSAuditor(t *testing.T) audit.TLSAuditor {
	t.Helper()
	a, err := tlsaudit.NewAuditor()
	if err != nil {
		t.Skipf("system roots unavailable: %v", err)
	}
	return a
}

func TestTLSModeNoAddressEndToEnd(t *testing.T) {
	cfg := model.Config{Domains: []string{"example.org"}, TimeoutSeconds: 5}
	dns := &fakeResolver{answers: map[string]resolution{"example.org": {}}}
	var out bytes.Buffer
	if code := runTLSWithAuditors(context.Background(), cfg, dns, realTLSAuditor(t), &out); code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	text := out.String()
	if !strings.Contains(text, "[FAIL] TLS-01 No IP address available for example.org") ||
		!strings.Contains(text, "Summary example.org: 0 PASS, 0 WARN, 1 FAIL, 3 SKIP") {
		t.Fatalf("unexpected output:\n%s", text)
	}
}

func TestTLSModeResolveTimeoutEndToEnd(t *testing.T) {
	cfg := model.Config{Domains: []string{"example.org"}, TimeoutSeconds: 5}
	dns := &fakeResolver{answers: map[string]resolution{"example.org": {err: context.DeadlineExceeded}}}
	var out bytes.Buffer
	if code := runTLSWithAuditors(context.Background(), cfg, dns, realTLSAuditor(t), &out); code != 0 {
		t.Fatalf("exit code = %d, want 0 (SKIP only)", code)
	}
	text := out.String()
	if !strings.Contains(text, "[SKIP] TLS-01 Timeout after 5 s") ||
		!strings.Contains(text, "Summary example.org: 0 PASS, 0 WARN, 0 FAIL, 4 SKIP") {
		t.Fatalf("unexpected output:\n%s", text)
	}
}

func TestRunTLSModeDNSFactoryError(t *testing.T) {
	var out, errOut bytes.Buffer
	code := runTLSMode(model.Config{Domains: []string{"example.org"}}, &out, &errOut, func(model.Config) (audit.DNSAuditor, error) {
		return nil, errors.New("fake DNS constructor failure")
	})
	if code != 2 || out.Len() != 0 || !strings.Contains(errOut.String(), "fake DNS constructor failure") {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
}

func TestRunTLSModeTLSFactoryError(t *testing.T) {
	orig := newTLSAuditor
	t.Cleanup(func() { newTLSAuditor = orig })
	newTLSAuditor = func() (audit.TLSAuditor, error) { return nil, errors.New("cannot load system root certificates") }

	var out, errOut bytes.Buffer
	code := runTLSMode(model.Config{Domains: []string{"example.org"}}, &out, &errOut, func(model.Config) (audit.DNSAuditor, error) {
		return &fakeResolver{}, nil
	})
	if code != 2 || out.Len() != 0 || !strings.Contains(errOut.String(), "root certificates") {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
}
