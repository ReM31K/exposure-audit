package tls

import (
	"context"
	ctls "crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"strings"
	"testing"

	"exposure-audit/internal/model"
)

func TestLegacyResultAllCombinations(t *testing.T) {
	outcomes := []probeOutcome{rejected, accepted, timedOut}
	for _, o10 := range outcomes {
		for _, o11 := range outcomes {
			got := legacyResult(o10, o11, 7)

			var want model.Status
			switch {
			case o10 == accepted || o11 == accepted:
				want = model.Fail
			case o10 == timedOut || o11 == timedOut:
				want = model.Skip
			default:
				want = model.Pass
			}
			if got.Status != want {
				t.Errorf("TLS1.0=%s TLS1.1=%s: got %s, want %s", o10, o11, got.Status, want)
			}
			if want == model.Fail {
				if strings.Contains(got.Message, "TLS 1.0") != (o10 == accepted) || strings.Contains(got.Message, "TLS 1.1") != (o11 == accepted) {
					t.Errorf("TLS1.0=%s TLS1.1=%s: message %q must name exactly the accepted versions", o10, o11, got.Message)
				}
			}
			if want == model.Skip && got.Message != "Timeout after 7 s" {
				t.Errorf("SKIP message = %q", got.Message)
			}
			if got.Evidence != "TLS 1.0: "+o10.String()+"; TLS 1.1: "+o11.String() {
				t.Errorf("evidence = %q", got.Evidence)
			}
		}
	}
}

func TestProbeOutcomeString(t *testing.T) {
	if rejected.String() != "rejected" || accepted.String() != "accepted" || timedOut.String() != "timeout" {
		t.Fatal("unexpected probe outcome names")
	}
}

func TestAllCipherSuitesIncludesInsecure(t *testing.T) {
	ids := allCipherSuites()
	want := len(ctls.CipherSuites()) + len(ctls.InsecureCipherSuites())
	if len(ids) != want {
		t.Fatalf("got %d suites, want %d", len(ids), want)
	}
	found := false
	for _, id := range ids {
		found = found || id == ctls.TLS_RSA_WITH_AES_128_CBC_SHA
	}
	if !found {
		t.Fatal("RSA key exchange suite must be offered")
	}
}

func legacyServer(t *testing.T, minVersion, maxVersion uint16, suites []uint16) *Auditor {
	p := newPKI(t)
	addr := serve(t, tlsCert(p.leaf, p.intermediate.cert), minVersion, maxVersion, suites)
	return newTestAuditor(dialTo(addr), x509.NewCertPool())
}

func TestProbeAcceptsTLS10(t *testing.T) {
	a := legacyServer(t, ctls.VersionTLS10, ctls.VersionTLS13, nil)
	if got := a.probe(context.Background(), testTarget(), testConfig(), ctls.VersionTLS10); got != accepted {
		t.Fatalf("TLS 1.0 probe = %s, want accepted", got)
	}
}

func TestProbeRejectedByModernServer(t *testing.T) {
	a := legacyServer(t, ctls.VersionTLS12, ctls.VersionTLS13, nil)
	for _, v := range []uint16{ctls.VersionTLS10, ctls.VersionTLS11} {
		if got := a.probe(context.Background(), testTarget(), testConfig(), v); got != rejected {
			t.Fatalf("probe %x = %s, want rejected", v, got)
		}
	}
}

func TestProbeDialRefusedIsRejected(t *testing.T) {
	a := newTestAuditor(func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("connection refused")
	}, nil)
	if got := a.probe(context.Background(), testTarget(), testConfig(), ctls.VersionTLS10); got != rejected {
		t.Fatalf("got %s, want rejected", got)
	}
}

func TestProbeDialTimeout(t *testing.T) {
	a := newTestAuditor(func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}, nil)
	if got := a.probe(shortContext(t), testTarget(), testConfig(), ctls.VersionTLS11); got != timedOut {
		t.Fatalf("got %s, want timeout", got)
	}
}

// Regression: Go's default client suites exclude RSA key exchange, so a
// server that accepts TLS 1.0 only with TLS_RSA_WITH_AES_128_CBC_SHA would be
// reported as rejecting TLS 1.0 (false PASS) if the probe used the defaults.
func TestProbeRSAKeyExchangeOnlyServer(t *testing.T) {
	// RSA key exchange needs an RSA server key.
	root := issue(t, certSpec{cn: "Root", isCA: true}, nil)
	leaf := issue(t, certSpec{cn: "example.org", dns: []string{"example.org"}, key: mustRSAKey(t, 2048)}, &root)
	addr := serve(t, tlsCert(leaf), ctls.VersionTLS10, ctls.VersionTLS10, []uint16{ctls.TLS_RSA_WITH_AES_128_CBC_SHA})
	a := newTestAuditor(dialTo(addr), x509.NewCertPool())

	o10 := a.probe(context.Background(), testTarget(), testConfig(), ctls.VersionTLS10)
	o11 := a.probe(context.Background(), testTarget(), testConfig(), ctls.VersionTLS11)
	got := legacyResult(o10, o11, 5)
	if got.Status != model.Fail || got.Message != "Server accepts TLS 1.0" {
		t.Fatalf("got %s %q (TLS1.0=%s TLS1.1=%s), want FAIL naming TLS 1.0", got.Status, got.Message, o10, o11)
	}
}
