package audit

import (
	"context"
	"testing"

	mdns "github.com/miekg/dns"

	"exposure-audit/internal/model"
)

type fakeDNSService struct {
	resolved []string
	queried  []string
}

func (f *fakeDNSService) Resolve(_ context.Context, domain string) (model.Target, error) {
	f.resolved = append(f.resolved, domain)
	return model.Target{Domain: domain}, nil
}

func (f *fakeDNSService) Query(_ context.Context, name string, rrType uint16, _ bool) (*mdns.Msg, error) {
	f.queried = append(f.queried, name)
	return &mdns.Msg{Rcode: mdns.RcodeSuccess}, nil
}

func TestDNSRunnerImplementsContractAndRunsRulesInOrder(t *testing.T) {
	fake := &fakeDNSService{}
	runner := &DNSRunner{client: fake}
	cfg := model.Config{Resolver: "1.1.1.1"}
	target, err := runner.Resolve(context.Background(), "www.example.org", cfg)
	if err != nil || target.Domain != "www.example.org" || len(fake.resolved) != 1 {
		t.Fatalf("Resolve() = (%+v, %v); calls=%v", target, err, fake.resolved)
	}

	got := runner.Audit(context.Background(), "www.example.org", cfg)
	expectedIDs := []string{"DNS-01", "DNS-02", "DNS-03", "DNS-04", "DNS-05", "DNS-06"}
	expectedStatuses := []model.Status{model.Warn, model.Fail, model.Warn, model.Skip, model.Skip, model.Pass}
	if len(got) != len(expectedIDs) {
		t.Fatalf("got %d rules; want 6", len(got))
	}
	for i, r := range got {
		if r.RuleID != expectedIDs[i] || r.Status != expectedStatuses[i] {
			t.Errorf("rule %d = %s/%s; want %s/%s", i, r.RuleID, r.Status, expectedIDs[i], expectedStatuses[i])
		}
		if r.VerifyCommand == "" {
			t.Errorf("rule %s missing verify command", r.RuleID)
		}
	}
	if len(fake.queried) == 0 {
		t.Fatal("DNS queries were never made")
	}
}

func TestNewDNSRunnerRejectsInvalidResolver(t *testing.T) {
	_, err := NewDNSRunner(model.Config{Resolver: "not-an-ip", TimeoutSeconds: 5})
	if err == nil {
		t.Fatal("expected invalid resolver error")
	}
}

func TestNewDNSRunnerAcceptsValidConfig(t *testing.T) {
	runner, err := NewDNSRunner(model.Config{Resolver: "1.1.1.1", TimeoutSeconds: 5})
	if err != nil || runner == nil {
		t.Fatalf("NewDNSRunner returned (%v, %v)", runner, err)
	}
}
