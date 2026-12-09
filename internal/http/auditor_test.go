package http

import (
	"context"
	"net"
	nethttp "net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"exposure-audit/internal/audit"
	"exposure-audit/internal/model"
)

// The package must satisfy the shared contract; asserted here so the
// production code does not import internal/audit.
var _ audit.HTTPAuditor = (*Auditor)(nil)

const testDomain = "example.test"

func testConfig() model.Config { return model.Config{TimeoutSeconds: 2} }

func testTarget() model.Target {
	return model.Target{Domain: testDomain, IP: netip.MustParseAddr("127.0.0.1")}
}

var handshakeOK = model.TLSState{HandshakeCompleted: true}

// newServer starts a local HTTP or HTTPS server (self-signed certificate)
// that is closed when the test ends.
func newServer(t *testing.T, tls bool, handler nethttp.HandlerFunc) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	if tls {
		srv = httptest.NewTLSServer(handler)
	} else {
		srv = httptest.NewServer(handler)
	}
	t.Cleanup(srv.Close)
	return srv
}

// newTestAuditor points ports 80 and 443 of the audited domain at the given
// local servers. A nil server is replaced by a closed port.
func newTestAuditor(t *testing.T, httpSrv, httpsSrv *httptest.Server) *Auditor {
	t.Helper()
	a := NewAuditor()
	a.httpPort = portOf(t, httpSrv)
	a.httpsPort = portOf(t, httpsSrv)
	return a
}

func portOf(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	if srv == nil {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		_, port, _ := net.SplitHostPort(ln.Addr().String())
		ln.Close()
		return port
	}
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return u.Port()
}

// timeoutDial fails like a connection that exceeded its deadline.
func timeoutDial(context.Context, string, string) (net.Conn, error) {
	return nil, &net.DNSError{Err: "i/o timeout", IsTimeout: true}
}

func ruleIDs(results []model.RuleResult) string {
	ids := make([]string, len(results))
	for i, r := range results {
		ids[i] = r.RuleID
	}
	return strings.Join(ids, " ")
}

const allIDs = "HTTP-01 HTTP-02 HTTP-03 HTTP-04 HTTP-05 HTTP-06 HTTP-07"

func TestNewAuditorUsesPorts80And443(t *testing.T) {
	a := NewAuditor()
	if a.httpPort != "80" || a.httpsPort != "443" || a.dial == nil {
		t.Fatalf("unexpected defaults: %+v", a)
	}
}

func TestAuditAllPass(t *testing.T) {
	httpSrv := chainServer(t, 0)
	httpsSrv := newServer(t, true, func(w nethttp.ResponseWriter, r *nethttp.Request) {
		if r.Host != testDomain {
			t.Errorf("Host header %q, want %q", r.Host, testDomain)
		}
		if r.URL.Path == securityTxtPath {
			w.Write([]byte("Contact: mailto:security@example.test\n"))
			return
		}
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Server", "nginx")
	})

	// httptest uses a self-signed certificate: the rules must still be
	// evaluated, because trust is reported by TLS-01 only.
	results := newTestAuditor(t, httpSrv, httpsSrv).Audit(context.Background(), testTarget(), testConfig(), handshakeOK)

	if got := ruleIDs(results); got != allIDs {
		t.Fatalf("rule order %q", got)
	}
	for _, r := range results {
		if r.Status != model.Pass {
			t.Errorf("%s: got %s %q", r.RuleID, r.Status, r.Message)
		}
	}
	wantVerify := []string{
		"curl -sIL --max-redirs 5 http://example.test/",
		"curl -sI https://example.test/",
		"curl -sI https://example.test/",
		"curl -sI https://example.test/",
		"curl -sI https://example.test/",
		"curl -sI https://example.test/",
		"curl -s https://example.test/.well-known/security.txt",
	}
	for i, r := range results {
		if r.VerifyCommand != wantVerify[i] {
			t.Errorf("%s verify %q, want %q", r.RuleID, r.VerifyCommand, wantVerify[i])
		}
	}
}

func TestAuditWeakConfiguration(t *testing.T) {
	httpSrv := newServer(t, false, func(w nethttp.ResponseWriter, _ *nethttp.Request) {
		w.WriteHeader(nethttp.StatusOK)
	})
	httpsSrv := newServer(t, true, func(w nethttp.ResponseWriter, r *nethttp.Request) {
		if r.URL.Path == securityTxtPath {
			nethttp.NotFound(w, r)
			return
		}
		// A redirect on the front page is not followed: its own headers count.
		w.Header().Set("Server", "Apache/2.4.58")
		w.Header().Set("Location", "https://other.test/")
		w.WriteHeader(nethttp.StatusFound)
	})

	results := newTestAuditor(t, httpSrv, httpsSrv).Audit(context.Background(), testTarget(), testConfig(), handshakeOK)

	want := []model.Status{model.Fail, model.Warn, model.Warn, model.Warn, model.Warn, model.Warn, model.Warn}
	for i, r := range results {
		if r.Status != want[i] {
			t.Errorf("%s: got %s %q, want %s", r.RuleID, r.Status, r.Message, want[i])
		}
	}
}

func TestAuditHandshakeNotCompletedSkipsHTTPS(t *testing.T) {
	httpsSrv := newServer(t, true, func(nethttp.ResponseWriter, *nethttp.Request) {
		t.Error("no HTTPS request may be sent when the handshake did not complete")
	})
	results := newTestAuditor(t, chainServer(t, 0), httpsSrv).Audit(context.Background(), testTarget(), testConfig(), model.TLSState{})

	if got := ruleIDs(results); got != allIDs {
		t.Fatalf("rule order %q", got)
	}
	if results[0].Status != model.Pass {
		t.Errorf("HTTP-01 does not depend on TLS: got %s %q", results[0].Status, results[0].Message)
	}
	for _, r := range results[1:] {
		if r.Status != model.Skip || r.Message != "TLS handshake not completed" {
			t.Errorf("%s: got %s %q", r.RuleID, r.Status, r.Message)
		}
		if r.VerifyCommand == "" {
			t.Errorf("%s: verify command missing", r.RuleID)
		}
	}
}

func TestAuditHTTPSPortClosedIsSkip(t *testing.T) {
	results := newTestAuditor(t, chainServer(t, 0), nil).Audit(context.Background(), testTarget(), testConfig(), handshakeOK)
	for _, r := range results[1:] {
		if r.Status != model.Skip || !strings.HasPrefix(r.Message, "HTTPS request failed: ") {
			t.Errorf("%s: got %s %q", r.RuleID, r.Status, r.Message)
		}
	}
}

func TestAuditTimeoutIsSkip(t *testing.T) {
	a := newTestAuditor(t, nil, nil)
	a.dial = timeoutDial
	results := a.Audit(context.Background(), testTarget(), testConfig(), handshakeOK)
	for _, r := range results {
		if r.Status != model.Skip || r.Message != "Timeout after 2 s" {
			t.Errorf("%s: got %s %q", r.RuleID, r.Status, r.Message)
		}
	}
}

func TestSecurityTxtBodyReadErrorIsSkip(t *testing.T) {
	httpsSrv := newServer(t, true, func(w nethttp.ResponseWriter, _ *nethttp.Request) {
		// Promise more bytes than are sent, then drop the connection.
		w.Header().Set("Content-Length", "100")
		w.Write([]byte("Contact:"))
		w.(nethttp.Flusher).Flush()
		panic(nethttp.ErrAbortHandler)
	})
	a := newTestAuditor(t, nil, httpsSrv)
	got := securityTxtRule(context.Background(), a.client(testTarget(), testConfig()), testDomain, testConfig())
	if got.Status != model.Skip || !strings.HasPrefix(got.Message, "Reading security.txt failed: ") {
		t.Fatalf("got %s %q", got.Status, got.Message)
	}
}

func TestAddress(t *testing.T) {
	a := &Auditor{httpPort: "8080", httpsPort: "8443"}
	target := model.Target{Domain: testDomain, IP: netip.MustParseAddr("2001:db8::1")}
	tests := []struct{ in, want string }{
		{"example.test:80", "[2001:db8::1]:8080"},
		{"example.test:443", "[2001:db8::1]:8443"},
		{"example.test:8000", "[2001:db8::1]:8000"},
		{"other.test:80", "other.test:80"},
	}
	for _, tt := range tests {
		if got := a.address(target, tt.in); got != tt.want {
			t.Errorf("address(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestNetworkSkip(t *testing.T) {
	timeout := networkSkip(&net.DNSError{Err: "i/o timeout", IsTimeout: true}, model.Config{TimeoutSeconds: 7}, "ignored")
	if timeout.Status != model.Skip || timeout.Message != "Timeout after 7 s" || timeout.Evidence == "" {
		t.Fatalf("timeout: %+v", timeout)
	}
	refused := networkSkip(&net.OpError{Op: "dial", Err: &net.AddrError{Err: "refused"}}, testConfig(), "HTTPS request failed")
	if refused.Status != model.Skip || !strings.HasPrefix(refused.Message, "HTTPS request failed: ") {
		t.Fatalf("refused: %+v", refused)
	}
}
