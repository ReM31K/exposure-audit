package tls

import (
	"crypto/x509"
	"errors"
	"fmt"
	"strings"

	"exposure-audit/internal/model"
)

// trustResult implements TLS-01 for a completed handshake. Go reports a
// SHA-1/MD5 rejection only inside UnknownAuthorityError's unexported hint, so
// weak signatures are detected from the presented certificates first.
func trustResult(err error, peers []*x509.Certificate) model.RuleResult {
	leaf := peers[0]
	result := model.RuleResult{
		Evidence: fmt.Sprintf("Subject: %s; Issuer: %s; SAN: %s", leaf.Subject, leaf.Issuer, strings.Join(leaf.DNSNames, ", ")),
	}
	if err == nil {
		result.Status = model.Pass
		result.Message = "Certificate chain is trusted and valid for the domain"
		return result
	}

	result.Status = model.Fail
	var hostnameErr x509.HostnameError
	var invalidErr x509.CertificateInvalidError
	switch {
	case hasWeakSignature(peers):
		result.Message = "Certificate signature algorithm not accepted"
	case errors.As(err, &hostnameErr):
		result.Message = "Certificate not valid for " + hostnameErr.Host
	case errors.As(err, &invalidErr) && invalidErr.Reason == x509.NotAuthorizedToSign:
		result.Message = "Certificate expired or not yet valid"
	default:
		result.Message = "Certificate is not trusted"
	}
	result.Evidence += "; Error: " + err.Error()
	return result
}

func hasWeakSignature(peers []*x509.Certificate) bool {
	for _, c := range peers {
		if weakSignature(c.SignatureAlgorithm) {
			return true
		}
	}
	return false
}

// weakSignature reports SHA-1 and MD5 based algorithms (TLS-01 and TLS-04).
func weakSignature(alg x509.SignatureAlgorithm) bool {
	switch alg {
	case x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1, x509.MD5WithRSA:
		return true
	}
	return false
}
