package tls

import (
	"context"
	ctls "crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"exposure-audit/internal/model"
)

func TestConnectTrustedChain(t *testing.T) {
	p := newPKI(t)
	addr := serve(t, tlsCert(p.leaf, p.intermediate.cert), ctls.VersionTLS12, ctls.VersionTLS13, nil)
	a := newTestAuditor(dialTo(addr), p.roots())

	state := a.Connect(context.Background(), testTarget(), testConfig())
	if !state.HandshakeCompleted || !state.CertificateTrusted || state.TimedOut {
		t.Fatalf("unexpected state: %+v", state)
	}
	if len(state.PeerCertificates) != 2 || !state.PeerCertificates[0].Equal(p.leaf.cert) {
		t.Fatalf("peer certificates not kept: %d", len(state.PeerCertificates))
	}
}

func TestConnectUntrustedStillCompletes(t *testing.T) {
	self := issue(t, certSpec{cn: "example.org", dns: []string{"example.org"}}, nil)
	addr := serve(t, tlsCert(self), ctls.VersionTLS12, ctls.VersionTLS13, nil)
	a := newTestAuditor(dialTo(addr), x509.NewCertPool())

	state := a.Connect(context.Background(), testTarget(), testConfig())
	if !state.HandshakeCompleted || state.CertificateTrusted || len(state.PeerCertificates) != 1 {
		t.Fatalf("self-signed certificate must complete untrusted: %+v", state)
	}
}

func TestConnectDialsIPPort443(t *testing.T) {
	var got string
	a := newTestAuditor(func(_ context.Context, _, addr string) (net.Conn, error) {
		got = addr
		return nil, errors.New("refused")
	}, nil)
	a.Connect(context.Background(), model.Target{Domain: "example.org", IP: netip.MustParseAddr("2001:db8::1")}, testConfig())
	if got != "[2001:db8::1]:443" {
		t.Fatalf("dialed %q", got)
	}
}

func TestConnectInvalidIPDoesNotDial(t *testing.T) {
	a := newTestAuditor(func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("dial must not be called without an IP")
		return nil, nil
	}, nil)
	state := a.Connect(context.Background(), model.Target{Domain: "example.org"}, testConfig())
	if state.HandshakeCompleted || state.TimedOut || !strings.Contains(state.FailureReason, "No IP address") {
		t.Fatalf("unexpected state: %+v", state)
	}
}

func TestConnectDialRefused(t *testing.T) {
	a := newTestAuditor(func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("connect: connection refused")
	}, nil)
	state := a.Connect(context.Background(), testTarget(), testConfig())
	if state.HandshakeCompleted || state.TimedOut || !strings.Contains(state.FailureReason, "connection refused") {
		t.Fatalf("unexpected state: %+v", state)
	}
}

// Timeouts are driven by a short parent deadline, so tests need not wait for
// the minimum one-second cfg.TimeoutSeconds.
func shortContext(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	t.Cleanup(cancel)
	return ctx
}

func TestConnectDialTimeout(t *testing.T) {
	a := newTestAuditor(func(ctx context.Context, _, _ string) (net.Conn, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}, nil)
	state := a.Connect(shortContext(t), testTarget(), testConfig())
	if state.HandshakeCompleted || !state.TimedOut {
		t.Fatalf("dial timeout must be recorded: %+v", state)
	}
}

func TestConnectHandshakeTimeout(t *testing.T) {
	a := newTestAuditor(func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		t.Cleanup(func() { server.Close() })
		return client, nil // the server end never reads or answers
	}, nil)
	state := a.Connect(shortContext(t), testTarget(), testConfig())
	if state.HandshakeCompleted || !state.TimedOut {
		t.Fatalf("handshake timeout must be recorded: %+v", state)
	}
}

func TestConnectNonTLSPeer(t *testing.T) {
	a := newTestAuditor(func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		go io.Copy(io.Discard, server) // net.Pipe is synchronous: keep draining
		go func() {
			server.Write([]byte("HTTP/1.0 400 Bad Request\r\n\r\n"))
			server.Close()
		}()
		return client, nil
	}, nil)
	state := a.Connect(context.Background(), testTarget(), testConfig())
	if state.HandshakeCompleted || state.TimedOut || state.FailureReason == "" {
		t.Fatalf("protocol error must be a non-timeout failure: %+v", state)
	}
}

type fakeNetError struct{ timeout bool }

func (e fakeNetError) Error() string   { return "fake" }
func (e fakeNetError) Timeout() bool   { return e.timeout }
func (e fakeNetError) Temporary() bool { return false }

func TestIsTimeout(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"deadline", context.DeadlineExceeded, true},
		{"net timeout", fakeNetError{timeout: true}, true},
		{"net non-timeout", fakeNetError{timeout: false}, false},
		{"plain error", errors.New("refused"), false},
		{"joined deadline", errors.Join(errors.New("A failed"), context.DeadlineExceeded), true},
		{"joined net timeout", errors.Join(errors.New("A failed"), fakeNetError{timeout: true}), true},
	}
	for _, c := range cases {
		if got := IsTimeout(c.err); got != c.want {
			t.Errorf("%s: IsTimeout = %v, want %v", c.name, got, c.want)
		}
	}
}
