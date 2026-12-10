package http

import (
	"context"
	"fmt"
	nethttp "net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"exposure-audit/internal/model"
)

// chainServer answers "/" and "/r<n>" with httpHops redirects that stay on
// http://, and then one redirect to https://.
func chainServer(t *testing.T, httpHops int) *httptest.Server {
	return newServer(t, false, func(w nethttp.ResponseWriter, r *nethttp.Request) {
		n := 0
		fmt.Sscanf(r.URL.Path, "/r%d", &n)
		if n < httpHops {
			nethttp.Redirect(w, r, fmt.Sprintf("/r%d", n+1), nethttp.StatusFound)
			return
		}
		nethttp.Redirect(w, r, "https://"+testDomain+"/", nethttp.StatusMovedPermanently)
	})
}

func runRedirectRule(a *Auditor) model.RuleResult {
	return redirectRule(context.Background(), a.client(testTarget(), testConfig()), testDomain, testConfig())
}

func TestRedirectDirectlyToHTTPS(t *testing.T) {
	got := runRedirectRule(newTestAuditor(t, chainServer(t, 0), nil))
	if got.Status != model.Pass || got.Message != "HTTP redirects to https://example.test/" {
		t.Fatalf("got %s %q", got.Status, got.Message)
	}
	if got.Evidence != "http://example.test/ -> https://example.test/" {
		t.Fatalf("evidence %q", got.Evidence)
	}
}

func TestRedirectFiveFollowedThenHTTPS(t *testing.T) {
	got := runRedirectRule(newTestAuditor(t, chainServer(t, 5), nil))
	if got.Status != model.Pass {
		t.Fatalf("got %s %q", got.Status, got.Message)
	}
	if hops := strings.Count(got.Evidence, " -> "); hops != 6 {
		t.Fatalf("evidence has %d arrows: %q", hops, got.Evidence)
	}
}

func TestRedirectSixthHTTPRedirectExceedsLimit(t *testing.T) {
	got := runRedirectRule(newTestAuditor(t, chainServer(t, 6), nil))
	if got.Status != model.Fail || got.Message != "More than 5 redirects without reaching HTTPS" {
		t.Fatalf("got %s %q", got.Status, got.Message)
	}
	if !strings.HasSuffix(got.Evidence, "http://example.test/r5") {
		t.Fatalf("the sixth redirect must not be followed: %q", got.Evidence)
	}
}

func TestRedirectNoRedirect(t *testing.T) {
	srv := newServer(t, false, func(w nethttp.ResponseWriter, _ *nethttp.Request) {
		w.WriteHeader(nethttp.StatusOK)
	})
	got := runRedirectRule(newTestAuditor(t, srv, nil))
	if got.Status != model.Fail || got.Message != "No redirect to HTTPS (HTTP 200 at http://example.test/)" {
		t.Fatalf("got %s %q", got.Status, got.Message)
	}
}

func TestRedirectWithoutLocationIsNotARedirect(t *testing.T) {
	srv := newServer(t, false, func(w nethttp.ResponseWriter, _ *nethttp.Request) {
		w.WriteHeader(nethttp.StatusFound)
	})
	got := runRedirectRule(newTestAuditor(t, srv, nil))
	if got.Status != model.Fail || !strings.HasPrefix(got.Message, "No redirect to HTTPS (HTTP 302") {
		t.Fatalf("got %s %q", got.Status, got.Message)
	}
}

func TestRedirectPortClosedIsSkip(t *testing.T) {
	got := runRedirectRule(newTestAuditor(t, nil, nil))
	if got.Status != model.Skip || !strings.HasPrefix(got.Message, "HTTP request to http://example.test/ failed") {
		t.Fatalf("got %s %q", got.Status, got.Message)
	}
}

func TestRedirectTimeoutIsSkip(t *testing.T) {
	a := newTestAuditor(t, nil, nil)
	a.dial = timeoutDial
	got := runRedirectRule(a)
	if got.Status != model.Skip || got.Message != "Timeout after 2 s" {
		t.Fatalf("got %s %q", got.Status, got.Message)
	}
}

func TestIsRedirect(t *testing.T) {
	for _, code := range []int{301, 302, 303, 307, 308} {
		if !isRedirect(code) {
			t.Errorf("%d must be a redirect", code)
		}
	}
	for _, code := range []int{200, 300, 304, 404} {
		if isRedirect(code) {
			t.Errorf("%d must not be a redirect", code)
		}
	}
}
