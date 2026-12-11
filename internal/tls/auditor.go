// Package tls implements TLS-01..TLS-04 of the Group 09 specification. Only
// Connect and the TLS-03 probes touch the network; every rule decision is a
// pure function so it can be branch-tested without live Internet access.
package tls

import (
	"context"
	ctls "crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"time"

	"exposure-audit/internal/model"
)

// dialFunc is injectable in this package's tests. Production uses net.Dialer.
type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// systemRoots is a package variable so tests can exercise its error branch.
var systemRoots = x509.SystemCertPool

// Auditor implements audit.TLSAuditor (asserted in the tests to keep this
// package free of an import of internal/audit). Its dependencies are injectable so
// tests can use local listeners, a fixed clock and a test root pool.
type Auditor struct {
	dial  dialFunc
	now   func() time.Time
	roots *x509.CertPool
}

// NewAuditor trusts the system (Docker image) roots. Missing intermediates
// are never downloaded.
func NewAuditor() (*Auditor, error) {
	roots, err := systemRoots()
	if err != nil {
		return nil, fmt.Errorf("cannot load system root certificates: %w", err)
	}
	return &Auditor{dial: (&net.Dialer{}).DialContext, now: time.Now, roots: roots}, nil
}

// Connect performs the main handshake with target.IP:443 using the domain as
// SNI. An untrusted certificate does not abort it: the chain is verified
// afterwards, so TLS-02..TLS-04 and HTTP can still inspect the server.
func (a *Auditor) Connect(ctx context.Context, target model.Target, cfg model.Config) model.TLSState {
	if !target.IP.IsValid() {
		return model.TLSState{FailureReason: "No IP address available for " + target.Domain}
	}
	conn, err := a.handshake(ctx, target, cfg, &ctls.Config{ServerName: target.Domain, InsecureSkipVerify: true})
	if err != nil {
		return model.TLSState{FailureReason: "TLS handshake failed: " + err.Error(), TimedOut: IsTimeout(err)}
	}
	defer conn.Close()
	peers := conn.ConnectionState().PeerCertificates
	return model.TLSState{
		HandshakeCompleted: true,
		CertificateTrusted: a.verify(target.Domain, peers) == nil,
		PeerCertificates:   peers,
	}
}

// Audit returns TLS-01..TLS-04 in specification order. TLS-02..TLS-04 are
// SKIP only when the main handshake did not complete.
func (a *Auditor) Audit(ctx context.Context, target model.Target, cfg model.Config, state model.TLSState) []model.RuleResult {
	d := target.Domain
	base := fmt.Sprintf("openssl s_client -connect %s:443 -servername %s", d, d)
	ids := [4]string{"TLS-01", "TLS-02", "TLS-03", "TLS-04"}
	commands := [4]string{base, base, fmt.Sprintf("openssl s_client -connect %s:443 -tls1 / -tls1_2", d), base + " -showcerts"}

	var results [4]model.RuleResult
	if !state.HandshakeCompleted {
		results[0] = handshakeFailure(state, cfg)
		for i := 1; i < len(results)-1; i++ {
			results[i] = model.RuleResult{Status: model.Skip, Message: "TLS handshake not completed"}
		}
	} else {
		peers := state.PeerCertificates
		results[0] = trustResult(a.verify(d, peers), peers)
		results[1] = expiryResult(peers[0], a.now())
		results[2] = legacyResult(a.probe(ctx, target, cfg, ctls.VersionTLS10), a.probe(ctx, target, cfg, ctls.VersionTLS11), cfg.TimeoutSeconds)
		results[3] = strengthResult(peers[0])
	}
	for i := range results {
		results[i].RuleID = ids[i]
		results[i].VerifyCommand = commands[i]
	}
	return results[:]
}

func handshakeFailure(state model.TLSState, cfg model.Config) model.RuleResult {
	if state.TimedOut {
		return model.RuleResult{Status: model.Skip, Message: fmt.Sprintf("Timeout after %d s", cfg.TimeoutSeconds), Evidence: state.FailureReason}
	}
	return model.RuleResult{Status: model.Fail, Message: state.FailureReason}
}

// handshake dials target.IP:443 and completes a TLS handshake. Dial and
// handshake are separate network operations, each bounded by the timeout.
func (a *Auditor) handshake(ctx context.Context, target model.Target, cfg model.Config, conf *ctls.Config) (*ctls.Conn, error) {
	timeout := time.Duration(cfg.TimeoutSeconds) * time.Second

	dialCtx, cancelDial := context.WithTimeout(ctx, timeout)
	defer cancelDial()
	raw, err := a.dial(dialCtx, "tcp", net.JoinHostPort(target.IP.String(), "443"))
	if err != nil {
		return nil, err
	}

	handshakeCtx, cancelHandshake := context.WithTimeout(ctx, timeout)
	defer cancelHandshake()
	conn := ctls.Client(raw, conf)
	if err := conn.HandshakeContext(handshakeCtx); err != nil {
		raw.Close()
		return nil, err
	}
	return conn, nil
}

// verify checks the presented chain against the root pool only; the server's
// extra certificates are offered as intermediates and nothing is fetched.
func (a *Auditor) verify(domain string, peers []*x509.Certificate) error {
	intermediates := x509.NewCertPool()
	for _, c := range peers[1:] {
		intermediates.AddCert(c)
	}
	_, err := peers[0].Verify(x509.VerifyOptions{
		Roots:         a.roots,
		Intermediates: intermediates,
		DNSName:       domain,
		CurrentTime:   a.now(),
	})
	return err
}

// IsTimeout reports whether err (or any error joined into it) is a timeout:
// a context deadline or a net.Error whose Timeout() is true. It decides when a
// network failure makes a rule SKIP instead of FAIL.
func IsTimeout(err error) bool {
	var netErr net.Error
	return errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &netErr) && netErr.Timeout())
}
