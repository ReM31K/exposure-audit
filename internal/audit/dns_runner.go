package audit

import (
	"context"

	"exposure-audit/internal/dns"
	"exposure-audit/internal/model"
)

// dnsService connects the DNS rule functions to address resolution. A narrow
// interface keeps the integration tests independent of public DNS servers.
type dnsService interface {
	dns.Querier
	Resolve(ctx context.Context, domainName string) (model.Target, error)
}

// DNSRunner implements the shared DNSAuditor contract. A new runner is created
// from the CLI configuration, so every query uses its configured resolver.
type DNSRunner struct {
	client dnsService
}

var _ DNSAuditor = (*DNSRunner)(nil)

func NewDNSRunner(cfg model.Config) (*DNSRunner, error) {
	client, err := dns.NewClient(cfg)
	if err != nil {
		return nil, err
	}
	return &DNSRunner{client: client}, nil
}

// Resolve selects the first IPv4 address, falling back to IPv6. DNS rules do
// not depend on the result; they still run when A/AAAA resolution fails.
func (r *DNSRunner) Resolve(ctx context.Context, domainName string, _ model.Config) (model.Target, error) {
	return r.client.Resolve(ctx, domainName)
}

// Audit evaluates exactly DNS-01..DNS-06 in specification order.
func (r *DNSRunner) Audit(ctx context.Context, domainName string, cfg model.Config) []model.RuleResult {
	return []model.RuleResult{
		dns.CheckSPF(ctx, r.client, domainName, cfg.Resolver),
		dns.CheckDMARC(ctx, r.client, domainName, cfg.Resolver),
		dns.CheckCAA(ctx, r.client, domainName, cfg.Resolver),
		dns.CheckDNSSEC(ctx, r.client, domainName, cfg.Resolver),
		dns.CheckNS(ctx, r.client, domainName, cfg.Resolver),
		dns.CheckCNAME(ctx, r.client, domainName, cfg.Resolver),
	}
}
