package tls

import (
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"strings"

	"exposure-audit/internal/model"
)

// strengthResult implements TLS-04 on the leaf only: RSA < 2048 bits,
// EC < 256 bits or a SHA-1/MD5 signature is FAIL. Other key types have no
// minimum in the specification.
func strengthResult(leaf *x509.Certificate) model.RuleResult {
	var problems []string
	key := leaf.PublicKeyAlgorithm.String()

	switch k := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		bits := k.N.BitLen()
		key = fmt.Sprintf("RSA %d bits", bits)
		if bits < 2048 {
			problems = append(problems, fmt.Sprintf("RSA key of %d bits (minimum 2048)", bits))
		}
	case *ecdsa.PublicKey:
		bits := k.Curve.Params().BitSize
		key = fmt.Sprintf("EC %d bits", bits)
		if bits <= 256 {
			problems = append(problems, fmt.Sprintf("EC key of %d bits (minimum 256)", bits))
		}
	}
	if weakSignature(leaf.SignatureAlgorithm) {
		problems = append(problems, "weak signature algorithm "+leaf.SignatureAlgorithm.String())
	}

	result := model.RuleResult{Evidence: fmt.Sprintf("Public key: %s; Signature: %s", key, leaf.SignatureAlgorithm)}
	if len(problems) > 0 {
		result.Status = model.Fail
		result.Message = "Weak certificate: " + strings.Join(problems, ", ")
		return result
	}
	result.Status = model.Pass
	result.Message = "Certificate key and signature are strong"
	return result
}
