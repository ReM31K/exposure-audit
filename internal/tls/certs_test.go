package tls

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	ctls "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/netip"
	"testing"
	"time"

	"exposure-audit/internal/model"
)

// testNow is the fixed clock used by every test; generated certificates are
// valid around it unless a test overrides the dates.
var testNow = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

var serial int64

type certSpec struct {
	cn        string
	dns       []string
	notBefore time.Time
	notAfter  time.Time
	isCA      bool
	sigAlg    x509.SignatureAlgorithm
	key       crypto.Signer // nil: fresh ECDSA P-256 key
}

type issued struct {
	cert *x509.Certificate
	key  crypto.Signer
}

// issue creates a certificate signed by parent, or self-signed when parent is nil.
func issue(t *testing.T, spec certSpec, parent *issued) issued {
	t.Helper()
	key := spec.key
	if key == nil {
		key = mustECKey(t, elliptic.P256())
	}
	if spec.notBefore.IsZero() {
		spec.notBefore = testNow.Add(-24 * time.Hour)
	}
	if spec.notAfter.IsZero() {
		spec.notAfter = testNow.Add(90 * 24 * time.Hour)
	}
	serial++
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: spec.cn},
		DNSNames:              spec.dns,
		NotBefore:             spec.notBefore,
		NotAfter:              spec.notAfter,
		IsCA:                  spec.isCA,
		BasicConstraintsValid: true,
		SignatureAlgorithm:    spec.sigAlg,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	signerCert, signerKey := tpl, key
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, signerCert, key.Public(), signerKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	return issued{cert: cert, key: key}
}

func mustECKey(t *testing.T, curve elliptic.Curve) crypto.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return k
}

func mustRSAKey(t *testing.T, bits int) crypto.Signer {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return k
}

// pki is a root -> intermediate -> leaf chain for example.org.
type pki struct {
	root, intermediate, leaf issued
}

func newPKI(t *testing.T) pki {
	t.Helper()
	root := issue(t, certSpec{cn: "Test Root", isCA: true}, nil)
	inter := issue(t, certSpec{cn: "Test Intermediate", isCA: true}, &root)
	leaf := issue(t, certSpec{cn: "example.org", dns: []string{"example.org", "www.example.org"}}, &inter)
	return pki{root: root, intermediate: inter, leaf: leaf}
}

func (p pki) roots() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(p.root.cert)
	return pool
}

// tlsCert builds the server certificate (leaf first, then the chain).
func tlsCert(leaf issued, chain ...*x509.Certificate) ctls.Certificate {
	c := ctls.Certificate{Certificate: [][]byte{leaf.cert.Raw}, PrivateKey: leaf.key, Leaf: leaf.cert}
	for _, x := range chain {
		c.Certificate = append(c.Certificate, x.Raw)
	}
	return c
}

// serve starts a local TLS listener that completes handshakes. Versions and
// cipher suites are always explicit, never Go's defaults.
func serve(t *testing.T, cert ctls.Certificate, minVersion, maxVersion uint16, suites []uint16) string {
	t.Helper()
	ln, err := ctls.Listen("tcp", "127.0.0.1:0", &ctls.Config{
		Certificates: []ctls.Certificate{cert},
		MinVersion:   minVersion,
		MaxVersion:   maxVersion,
		CipherSuites: suites,
	})
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				c.(*ctls.Conn).Handshake()
				c.Close()
			}()
		}
	}()
	return ln.Addr().String()
}

// dialTo ignores the requested address and connects to a local listener.
func dialTo(addr string) dialFunc {
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
}

func newTestAuditor(dial dialFunc, roots *x509.CertPool) *Auditor {
	return &Auditor{dial: dial, now: func() time.Time { return testNow }, roots: roots}
}

func testTarget() model.Target {
	return model.Target{Domain: "example.org", IP: netip.MustParseAddr("192.0.2.10")}
}

func testConfig() model.Config {
	return model.Config{TimeoutSeconds: 5}
}

func TestHelperChainVerifies(t *testing.T) {
	p := newPKI(t)
	a := newTestAuditor(nil, p.roots())
	if err := a.verify("example.org", []*x509.Certificate{p.leaf.cert, p.intermediate.cert}); err != nil {
		t.Fatalf("generated chain should verify: %v", err)
	}
}
