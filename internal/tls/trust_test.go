package tls

import (
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"exposure-audit/internal/model"
)

func trustCheck(a *Auditor, domain string, peers ...*x509.Certificate) model.RuleResult {
	return trustResult(a.verify(domain, peers), peers)
}

func TestTrustResult(t *testing.T) {
	p := newPKI(t)
	a := newTestAuditor(nil, p.roots())

	sha1Leaf := issue(t, certSpec{cn: "example.org", dns: []string{"example.org"}, sigAlg: x509.ECDSAWithSHA1}, &issued{
		cert: p.intermediate.cert, key: p.intermediate.key,
	})
	rsaRoot := issue(t, certSpec{cn: "RSA Root", isCA: true, key: mustRSAKey(t, 2048)}, nil)
	sha1Inter := issue(t, certSpec{cn: "SHA1 Intermediate", isCA: true, sigAlg: x509.SHA1WithRSA}, &rsaRoot)
	leafUnderSHA1 := issue(t, certSpec{cn: "example.org", dns: []string{"example.org"}}, &sha1Inter)
	sha1Pool := x509.NewCertPool()
	sha1Pool.AddCert(rsaRoot.cert)
	expired := issue(t, certSpec{cn: "example.org", dns: []string{"example.org"}, notAfter: testNow.Add(-time.Hour)}, &p.intermediate)
	notYet := issue(t, certSpec{cn: "example.org", dns: []string{"example.org"}, notBefore: testNow.Add(time.Hour)}, &p.intermediate)
	wildcard := issue(t, certSpec{cn: "*.example.org", dns: []string{"*.example.org"}}, &p.intermediate)
	selfSigned := issue(t, certSpec{cn: "example.org", dns: []string{"example.org"}}, nil)

	cases := []struct {
		name    string
		auditor *Auditor
		domain  string
		peers   []*x509.Certificate
		status  model.Status
		message string
	}{
		{"valid chain", a, "example.org", []*x509.Certificate{p.leaf.cert, p.intermediate.cert}, model.Pass, "trusted"},
		{"unknown root", a, "example.org", []*x509.Certificate{selfSigned.cert}, model.Fail, "not trusted"},
		{"missing intermediate not fetched", a, "example.org", []*x509.Certificate{p.leaf.cert}, model.Fail, "not trusted"},
		{"expired", a, "example.org", []*x509.Certificate{expired.cert, p.intermediate.cert}, model.Fail, "expired or not yet valid"},
		{"not yet valid", a, "example.org", []*x509.Certificate{notYet.cert, p.intermediate.cert}, model.Fail, "expired or not yet valid"},
		{"name mismatch", a, "other.org", []*x509.Certificate{p.leaf.cert, p.intermediate.cert}, model.Fail, "not valid for other.org"},
		{"wildcard one label", a, "www.example.org", []*x509.Certificate{wildcard.cert, p.intermediate.cert}, model.Pass, "trusted"},
		{"wildcard two labels", a, "a.b.example.org", []*x509.Certificate{wildcard.cert, p.intermediate.cert}, model.Fail, "not valid for a.b.example.org"},
		{"sha1 leaf", a, "example.org", []*x509.Certificate{sha1Leaf.cert, p.intermediate.cert}, model.Fail, "signature algorithm not accepted"},
		{"sha1 intermediate", newTestAuditor(nil, sha1Pool), "example.org", []*x509.Certificate{leafUnderSHA1.cert, sha1Inter.cert}, model.Fail, "signature algorithm not accepted"},
	}
	for _, c := range cases {
		got := trustCheck(c.auditor, c.domain, c.peers...)
		if got.Status != c.status || !strings.Contains(got.Message, c.message) {
			t.Errorf("%s: got %s %q, want %s containing %q", c.name, got.Status, got.Message, c.status, c.message)
		}
		if !strings.Contains(got.Evidence, "Subject:") {
			t.Errorf("%s: evidence missing subject: %q", c.name, got.Evidence)
		}
	}
}

// A certificate that is invalid for a reason other than its dates (for
// example a CA not authorised to sign) falls through to "not trusted".
func TestTrustResultInvalidNonExpiry(t *testing.T) {
	leaf := &x509.Certificate{}
	err := x509.CertificateInvalidError{Cert: leaf, Reason: x509.NotAuthorizedToSign}
	got := trustResult(err, []*x509.Certificate{leaf})
	if got.Status != model.Fail || !strings.Contains(got.Message, "not trusted") {
		t.Fatalf("got %s %q", got.Status, got.Message)
	}
}

func TestWeakSignature(t *testing.T) {
	weak := []x509.SignatureAlgorithm{x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1, x509.MD5WithRSA}
	for _, alg := range weak {
		if !weakSignature(alg) {
			t.Errorf("%s must be weak", alg)
		}
	}
	for _, alg := range []x509.SignatureAlgorithm{x509.SHA256WithRSA, x509.ECDSAWithSHA256, x509.PureEd25519} {
		if weakSignature(alg) {
			t.Errorf("%s must not be weak", alg)
		}
	}
}
