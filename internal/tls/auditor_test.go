package tls

import (
	"context"
	"crypto/x509"
	"errors"
	"testing"

	"exposure-audit/internal/audit"
	"exposure-audit/internal/model"
)

var _ audit.TLSAuditor = (*Auditor)(nil)

func TestNewAuditorUsesSystemRoots(t *testing.T) {
	pool := x509.NewCertPool()
	orig := systemRoots
	t.Cleanup(func() { systemRoots = orig })
	systemRoots = func() (*x509.CertPool, error) { return pool, nil }

	a, err := NewAuditor()
	if err != nil {
		t.Fatalf("NewAuditor: %v", err)
	}
	if a.roots != pool || a.dial == nil || a.now == nil {
		t.Fatalf("dependencies not initialised: %+v", a)
	}
}

func TestNewAuditorRootPoolError(t *testing.T) {
	orig := systemRoots
	t.Cleanup(func() { systemRoots = orig })
	systemRoots = func() (*x509.CertPool, error) { return nil, errors.New("no roots") }

	if _, err := NewAuditor(); err == nil {
		t.Fatal("expected error when the system root pool cannot be loaded")
	}
}

func TestAuditRuleOrderAndVerifyCommands(t *testing.T) {
	a := newTestAuditor(nil, nil)
	results := a.Audit(context.Background(), testTarget(), testConfig(), model.TLSState{FailureReason: "x"})

	base := "openssl s_client -connect example.org:443 -servername example.org"
	want := []struct{ id, cmd string }{
		{"TLS-01", base},
		{"TLS-02", base},
		{"TLS-03", "openssl s_client -connect example.org:443 -tls1 / -tls1_1"},
		{"TLS-04", base + " -showcerts"},
	}
	if len(results) != len(want) {
		t.Fatalf("got %d results, want 4", len(results))
	}
	for i, w := range want {
		if results[i].RuleID != w.id || results[i].VerifyCommand != w.cmd {
			t.Errorf("result %d = %q / %q, want %q / %q", i, results[i].RuleID, results[i].VerifyCommand, w.id, w.cmd)
		}
	}
}
