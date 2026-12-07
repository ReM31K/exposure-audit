package tls

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/x509"
	"math/big"
	"strings"
	"testing"

	"exposure-audit/internal/model"
)

// Certificates are built by hand: TLS-04 only reads the public key and the
// signature algorithm, and some weak combinations (MD5) can no longer be
// generated with crypto/x509.
func rsaKey(bits int) *rsa.PublicKey {
	return &rsa.PublicKey{N: new(big.Int).Lsh(big.NewInt(1), uint(bits-1)), E: 65537}
}

func TestStrengthResult(t *testing.T) {
	cases := []struct {
		name    string
		cert    *x509.Certificate
		status  model.Status
		message string
	}{
		{"RSA 1024", &x509.Certificate{PublicKey: rsaKey(1024), SignatureAlgorithm: x509.SHA256WithRSA}, model.Fail, "RSA key of 1024 bits"},
		{"RSA 2048", &x509.Certificate{PublicKey: rsaKey(2048), SignatureAlgorithm: x509.SHA256WithRSA}, model.Pass, "strong"},
		{"EC P-224", &x509.Certificate{PublicKey: &ecdsa.PublicKey{Curve: elliptic.P224()}, SignatureAlgorithm: x509.ECDSAWithSHA256}, model.Fail, "EC key of 224 bits"},
		{"EC P-256", &x509.Certificate{PublicKey: &ecdsa.PublicKey{Curve: elliptic.P256()}, SignatureAlgorithm: x509.ECDSAWithSHA256}, model.Pass, "strong"},
		{"Ed25519", &x509.Certificate{PublicKey: ed25519.PublicKey(make([]byte, 32)), PublicKeyAlgorithm: x509.Ed25519, SignatureAlgorithm: x509.PureEd25519}, model.Pass, "strong"},
		{"SHA1WithRSA", &x509.Certificate{PublicKey: rsaKey(2048), SignatureAlgorithm: x509.SHA1WithRSA}, model.Fail, "weak signature algorithm SHA1-RSA"},
		{"ECDSAWithSHA1", &x509.Certificate{PublicKey: &ecdsa.PublicKey{Curve: elliptic.P256()}, SignatureAlgorithm: x509.ECDSAWithSHA1}, model.Fail, "weak signature algorithm"},
		{"DSAWithSHA1", &x509.Certificate{SignatureAlgorithm: x509.DSAWithSHA1}, model.Fail, "weak signature algorithm"},
		{"MD5WithRSA", &x509.Certificate{PublicKey: rsaKey(2048), SignatureAlgorithm: x509.MD5WithRSA}, model.Fail, "weak signature algorithm MD5-RSA"},
		{"weak key and signature", &x509.Certificate{PublicKey: rsaKey(1024), SignatureAlgorithm: x509.SHA1WithRSA}, model.Fail, "RSA key of 1024 bits (minimum 2048), weak signature"},
	}
	for _, c := range cases {
		got := strengthResult(c.cert)
		if got.Status != c.status || !strings.Contains(got.Message, c.message) {
			t.Errorf("%s: got %s %q, want %s containing %q", c.name, got.Status, got.Message, c.status, c.message)
		}
	}
}

func TestStrengthEvidence(t *testing.T) {
	got := strengthResult(&x509.Certificate{PublicKey: &ecdsa.PublicKey{Curve: elliptic.P256()}, SignatureAlgorithm: x509.ECDSAWithSHA256})
	if got.Evidence != "Public key: EC 256 bits; Signature: ECDSA-SHA256" {
		t.Fatalf("evidence = %q", got.Evidence)
	}
}

// The leaf decides TLS-04: a SHA-1 intermediate fails TLS-01 only.
func TestStrengthIgnoresSHA1Intermediate(t *testing.T) {
	root := issue(t, certSpec{cn: "Root", isCA: true, key: mustRSAKey(t, 2048)}, nil)
	inter := issue(t, certSpec{cn: "SHA1 Intermediate", isCA: true, sigAlg: x509.SHA1WithRSA}, &root)
	leaf := issue(t, certSpec{cn: "example.org", dns: []string{"example.org"}, key: mustRSAKey(t, 2048)}, &inter)
	if got := strengthResult(leaf.cert); got.Status != model.Pass {
		t.Fatalf("got %s %q, want PASS", got.Status, got.Message)
	}
}
