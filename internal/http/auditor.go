// Package http implements HTTP-01..HTTP-07 of the Group 09 specification.
// Only the request helpers touch the network; every rule decision is a pure
// function so it can be tested without live Internet access.
package http

import (
	"context"
	ctls "crypto/tls"
	"fmt"
	"net"
	nethttp "net/http"
	"net/url"
	"time"

	"exposure-audit/internal/model"
	tlsaudit "exposure-audit/internal/tls"
)

// dialFunc is injectable in this package's tests. Production uses net.Dialer.
type dialFunc func(ctx context.Context, network, address string) (net.Conn, error)

// Auditor implements audit.HTTPAuditor. Connections to the audited domain go
// to the address selected in step 4 (target.IP), on ports 80 and 443. The
// ports are fields only so tests can point them at local servers.
type Auditor struct {
	dial      dialFunc
	httpPort  string
	httpsPort string
}

// NewAuditor returns an Auditor that uses ports 80 and 443.
func NewAuditor() *Auditor {
	return &Auditor{dial: (&net.Dialer{}).DialContext, httpPort: "80", httpsPort: "443"}
}

// Audit returns HTTP-01..HTTP-07 in specification order. HTTP-02..HTTP-07
// are SKIP only when the main TLS handshake did not complete; an untrusted
// certificate does not stop them (it is reported once, by TLS-01).
func (a *Auditor) Audit(ctx context.Context, target model.Target, cfg model.Config, tlsState model.TLSState) []model.RuleResult {
	client := a.client(target, cfg)
	d := target.Domain

	results := []model.RuleResult{redirectRule(ctx, client, d, cfg)}
	results[0].RuleID = "HTTP-01"
	results[0].VerifyCommand = fmt.Sprintf("curl -sIL --max-redirs %d http://%s/", maxRedirects, d)

	return append(results, httpsRules(ctx, client, d, cfg, tlsState)...)
}

// httpsRules implements HTTP-02..HTTP-07. HTTP-02..HTTP-06 share the headers
// of one GET https://<D>/ without following redirects.
func httpsRules(ctx context.Context, client *nethttp.Client, domain string, cfg model.Config, state model.TLSState) []model.RuleResult {
	ids := [6]string{"HTTP-02", "HTTP-03", "HTTP-04", "HTTP-05", "HTTP-06", "HTTP-07"}
	var results [6]model.RuleResult

	if !state.HandshakeCompleted {
		for i := range results {
			results[i] = model.RuleResult{Status: model.Skip, Message: "TLS handshake not completed"}
		}
	} else {
		header, err := fetchHeaders(ctx, client, &url.URL{Scheme: "https", Host: domain, Path: "/"})
		if err != nil {
			for i := 0; i < 5; i++ {
				results[i] = networkSkip(err, cfg, "HTTPS request failed")
			}
		} else {
			results[0] = hstsResult(header)
			results[1] = cspResult(header)
			results[2] = nosniffFramingResult(header)
			results[3] = referrerResult(header)
			results[4] = serverResult(header)
		}
		results[5] = securityTxtRule(ctx, client, domain, cfg)
	}

	headCommand := fmt.Sprintf("curl -sI https://%s/", domain)
	for i := range results {
		results[i].RuleID = ids[i]
		results[i].VerifyCommand = headCommand
	}
	results[5].VerifyCommand = fmt.Sprintf("curl -s https://%s%s", domain, securityTxtPath)
	return results[:]
}

// client never follows redirects by itself (HTTP-01 follows them by hand)
// and bounds every request by the configured timeout. Certificates are not
// verified here: trust is TLS-01's job.
func (a *Auditor) client(target model.Target, cfg model.Config) *nethttp.Client {
	transport := &nethttp.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return a.dial(ctx, network, a.address(target, addr))
		},
		TLSClientConfig:   &ctls.Config{InsecureSkipVerify: true},
		DisableKeepAlives: true,
	}
	return &nethttp.Client{
		Transport: transport,
		Timeout:   time.Duration(cfg.TimeoutSeconds) * time.Second,
		CheckRedirect: func(*nethttp.Request, []*nethttp.Request) error {
			return nethttp.ErrUseLastResponse
		},
	}
}

// address sends connections for the audited domain to target.IP. Any other
// host is dialed unchanged.
func (a *Auditor) address(target model.Target, addr string) string {
	host, port, _ := net.SplitHostPort(addr)
	if host != target.Domain {
		return addr
	}
	switch port {
	case "80":
		port = a.httpPort
	case "443":
		port = a.httpsPort
	}
	return net.JoinHostPort(target.IP.String(), port)
}

// get sends one GET request. The request is built directly because the URL
// is already parsed.
func get(ctx context.Context, client *nethttp.Client, u *url.URL) (*nethttp.Response, error) {
	req := (&nethttp.Request{Method: nethttp.MethodGet, URL: u, Header: nethttp.Header{}, Host: u.Host}).WithContext(ctx)
	return client.Do(req)
}

func fetchHeaders(ctx context.Context, client *nethttp.Client, u *url.URL) (nethttp.Header, error) {
	resp, err := get(ctx, client, u)
	if err != nil {
		return nil, err
	}
	resp.Body.Close()
	return resp.Header, nil
}

// networkSkip turns a request error into SKIP: a timeout uses the same
// message as TLS, anything else gives the reason.
func networkSkip(err error, cfg model.Config, reason string) model.RuleResult {
	if tlsaudit.IsTimeout(err) {
		return model.RuleResult{Status: model.Skip, Message: fmt.Sprintf("Timeout after %d s", cfg.TimeoutSeconds), Evidence: err.Error()}
	}
	return model.RuleResult{Status: model.Skip, Message: reason + ": " + err.Error(), Evidence: err.Error()}
}
