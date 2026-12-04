// Package audit declares integration contracts; implementations live in their own packages.
package audit

import (
	"context"

	"exposure-audit/internal/model"
)

// DNSAuditor resolves the target and audits the six DNS rules. Its implementation
// should enforce the requested resolver and UDP->TCP truncation fallback.
type DNSAuditor interface {
	Resolve(ctx context.Context, domainName string, cfg model.Config) (model.Target, error)
	Audit(ctx context.Context, domainName string, cfg model.Config) []model.RuleResult
}

// TLSAuditor performs a handshake and audits TLS-01..TLS-04.
// HTTP-only checks may still require Connect, but must not display TLS rules.
type TLSAuditor interface {
	Connect(ctx context.Context, target model.Target, cfg model.Config) model.TLSState
	Audit(ctx context.Context, target model.Target, cfg model.Config, state model.TLSState) []model.RuleResult
}

// HTTPAuditor performs HTTP-01..HTTP-07. It uses TLSState to decide when
// HTTP-02..HTTP-07 should be SKIP (only if the handshake failed).
type HTTPAuditor interface {
	Audit(ctx context.Context, target model.Target, cfg model.Config, tlsState model.TLSState) []model.RuleResult
}
