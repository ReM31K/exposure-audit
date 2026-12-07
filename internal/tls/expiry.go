package tls

import (
	"crypto/x509"
	"fmt"
	"time"

	"exposure-audit/internal/model"
)

// expiryResult implements TLS-02. Remaining time is truncated to whole days
// (29.9 -> 29); fewer than 30 days, including expired certificates, is WARN.
func expiryResult(leaf *x509.Certificate, now time.Time) model.RuleResult {
	days := int(leaf.NotAfter.Sub(now).Hours() / 24)
	expiry := leaf.NotAfter.UTC().Format("2006-01-02 15:04:05 UTC")
	result := model.RuleResult{Evidence: "Not After: " + expiry}

	switch {
	case days >= 30:
		result.Status = model.Pass
		result.Message = fmt.Sprintf("Certificate expires in %d days (%s)", days, expiry)
	case leaf.NotAfter.Before(now):
		result.Status = model.Warn
		result.Message = "Certificate expired on " + expiry
	default:
		result.Status = model.Warn
		result.Message = fmt.Sprintf("Certificate expires in %d days (%s)", days, expiry)
	}
	return result
}
