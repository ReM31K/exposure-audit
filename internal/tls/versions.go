package tls

import (
	"context"
	ctls "crypto/tls"
	"fmt"
	"strings"

	"exposure-audit/internal/model"
)

type probeOutcome int

const (
	rejected probeOutcome = iota
	accepted
	timedOut
)

func (o probeOutcome) String() string {
	switch o {
	case accepted:
		return "accepted"
	case timedOut:
		return "timeout"
	}
	return "rejected"
}

// probe attempts one handshake limited to a single legacy version. Every
// cipher suite is offered (Go's defaults omit RSA key exchange and 3DES) and
// the certificate is ignored, so only version support decides the outcome.
// Any error other than a timeout counts as rejected.
func (a *Auditor) probe(ctx context.Context, target model.Target, cfg model.Config, version uint16) probeOutcome {
	conn, err := a.handshake(ctx, target, cfg, &ctls.Config{
		ServerName:         target.Domain,
		InsecureSkipVerify: true,
		MinVersion:         version,
		MaxVersion:         version,
		CipherSuites:       allCipherSuites(),
	})
	if err == nil {
		conn.Close()
		return accepted
	}
	if IsTimeout(err) {
		return timedOut
	}
	return rejected
}

func allCipherSuites() []uint16 {
	var ids []uint16
	for _, s := range append(ctls.CipherSuites(), ctls.InsecureCipherSuites()...) {
		ids = append(ids, s.ID)
	}
	return ids
}

// legacyResult implements TLS-03: any accepted version is FAIL; otherwise a
// timeout makes the rule SKIP; both rejected is PASS.
func legacyResult(tls10, tls11 probeOutcome, timeoutSeconds int) model.RuleResult {
	result := model.RuleResult{Evidence: fmt.Sprintf("TLS 1.0: %s; TLS 1.1: %s", tls10, tls11)}

	var acceptedVersions []string
	if tls10 == accepted {
		acceptedVersions = append(acceptedVersions, "TLS 1.0")
	}
	if tls11 == accepted {
		acceptedVersions = append(acceptedVersions, "TLS 1.1")
	}

	switch {
	case len(acceptedVersions) > 0:
		result.Status = model.Fail
		result.Message = "Server accepts " + strings.Join(acceptedVersions, " and ")
	case tls10 == timedOut || tls11 == timedOut:
		result.Status = model.Skip
		result.Message = fmt.Sprintf("Timeout after %d s", timeoutSeconds)
	default:
		result.Status = model.Pass
		result.Message = "Server rejects TLS 1.0 and TLS 1.1"
	}
	return result
}
