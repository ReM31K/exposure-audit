package tls

import (
	"context"
	ctls "crypto/tls"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"exposure-audit/internal/model"
)

func statuses(results []model.RuleResult) []model.Status {
	var s []model.Status
	for _, r := range results {
		s = append(s, r.Status)
	}
	return s
}

func assertStatuses(t *testing.T, results []model.RuleResult, want ...model.Status) {
	t.Helper()
	got := statuses(results)
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestAuditHandshakeFailure(t *testing.T) {
	a := newTestAuditor(nil, nil)
	state := model.TLSState{FailureReason: "TLS handshake failed: connection refused"}
	results := a.Audit(context.Background(), testTarget(), testConfig(), state)

	assertStatuses(t, results, model.Fail, model.Skip, model.Skip, model.Skip)
	if results[0].Message != state.FailureReason {
		t.Errorf("TLS-01 message = %q", results[0].Message)
	}
	for _, r := range results[1:] {
		if r.Message != "TLS handshake not completed" {
			t.Errorf("%s message = %q", r.RuleID, r.Message)
		}
	}
}

func TestAuditHandshakeTimeout(t *testing.T) {
	a := newTestAuditor(nil, nil)
	state := model.TLSState{FailureReason: "TLS handshake failed: context deadline exceeded", TimedOut: true}
	results := a.Audit(context.Background(), testTarget(), model.Config{TimeoutSeconds: 3}, state)

	assertStatuses(t, results, model.Skip, model.Skip, model.Skip, model.Skip)
	if results[0].Message != "Timeout after 3 s" || results[0].Evidence != state.FailureReason {
		t.Errorf("TLS-01 = %q / %q", results[0].Message, results[0].Evidence)
	}
}

// End to end against a modern local server with a trusted chain.
func TestAuditAllPass(t *testing.T) {
	p := newPKI(t)
	addr := serve(t, tlsCert(p.leaf, p.intermediate.cert), ctls.VersionTLS12, ctls.VersionTLS13, nil)
	a := newTestAuditor(dialTo(addr), p.roots())

	state := a.Connect(context.Background(), testTarget(), testConfig())
	results := a.Audit(context.Background(), testTarget(), testConfig(), state)
	assertStatuses(t, results, model.Pass, model.Pass, model.Pass, model.Pass)
}

// An untrusted certificate is reported only by TLS-01; the other rules still
// evaluate the certificate and the server.
func TestAuditUntrustedCertificateContinues(t *testing.T) {
	self := issue(t, certSpec{cn: "example.org", dns: []string{"example.org"}, notAfter: testNow.Add(10 * 24 * time.Hour)}, nil)
	addr := serve(t, tlsCert(self), ctls.VersionTLS10, ctls.VersionTLS13, nil)
	a := newTestAuditor(dialTo(addr), x509.NewCertPool())

	state := a.Connect(context.Background(), testTarget(), testConfig())
	results := a.Audit(context.Background(), testTarget(), testConfig(), state)
	assertStatuses(t, results, model.Fail, model.Warn, model.Fail, model.Pass)
	if !strings.Contains(results[2].Message, "TLS 1.0 and TLS 1.1") {
		t.Errorf("TLS-03 message = %q", results[2].Message)
	}
}
