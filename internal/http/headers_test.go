package http

import (
	nethttp "net/http"
	"strings"
	"testing"

	"exposure-audit/internal/model"
)

// headers builds a response header from name/value pairs.
func headers(pairs ...string) nethttp.Header {
	h := nethttp.Header{}
	for i := 0; i < len(pairs); i += 2 {
		h.Set(pairs[i], pairs[i+1])
	}
	return h
}

func TestHSTSResult(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		status  model.Status
		message string
	}{
		{"missing", "", model.Warn, "Strict-Transport-Security header missing"},
		{"not a number", "max-age=abc", model.Warn, "HSTS max-age missing or not a number"},
		{"no max-age directive", "includeSubDomains", model.Warn, "HSTS max-age missing or not a number"},
		{"one below the minimum", "max-age=15551999", model.Warn, "HSTS max-age=15551999 is below 15552000"},
		{"exactly the minimum", "max-age=15552000", model.Pass, "HSTS max-age=15552000"},
		{"one year with other directives", "includeSubDomains; max-age=31536000; preload", model.Pass, "HSTS max-age=31536000"},
		{"directive name without case, quoted value", `MAX-AGE="31536000"`, model.Pass, "HSTS max-age=31536000"},
		{"zero", "max-age=0", model.Warn, "HSTS max-age=0 is below 15552000"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := nethttp.Header{}
			if tt.value != "" {
				h.Set("Strict-Transport-Security", tt.value)
			}
			got := hstsResult(h)
			if got.Status != tt.status || got.Message != tt.message {
				t.Fatalf("got %s %q, want %s %q", got.Status, got.Message, tt.status, tt.message)
			}
		})
	}
}

func TestCSPAndReferrerResult(t *testing.T) {
	rules := []struct {
		name   string
		header string
		check  func(nethttp.Header) model.RuleResult
	}{
		{"HTTP-03", "Content-Security-Policy", cspResult},
		{"HTTP-05", "Referrer-Policy", referrerResult},
	}
	for _, rule := range rules {
		t.Run(rule.name, func(t *testing.T) {
			if got := rule.check(nethttp.Header{}); got.Status != model.Warn || got.Message != rule.header+" header missing" {
				t.Fatalf("missing: got %s %q", got.Status, got.Message)
			}
			if got := rule.check(headers(rule.header, "   ")); got.Status != model.Warn {
				t.Fatalf("empty: got %s %q", got.Status, got.Message)
			}
			got := rule.check(headers(rule.header, "default-src 'self'"))
			if got.Status != model.Pass || got.Message != rule.header+" header present" {
				t.Fatalf("present: got %s %q", got.Status, got.Message)
			}
			if got.Evidence != rule.header+": default-src 'self'" {
				t.Fatalf("evidence: %q", got.Evidence)
			}
		})
	}
}

func TestNosniffFramingResult(t *testing.T) {
	tests := []struct {
		name    string
		header  nethttp.Header
		status  model.Status
		missing []string // parts that must be named in the message
	}{
		{"nosniff and X-Frame-Options DENY", headers("X-Content-Type-Options", "nosniff", "X-Frame-Options", "DENY"), model.Pass, nil},
		{"values without case", headers("X-Content-Type-Options", "NoSniff", "X-Frame-Options", "sameorigin"), model.Pass, nil},
		{"frame-ancestors in CSP", headers("X-Content-Type-Options", "nosniff", "Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"), model.Pass, nil},
		{"nosniff missing", headers("X-Frame-Options", "DENY"), model.Warn, []string{"X-Content-Type-Options: nosniff"}},
		{"nosniff wrong value", headers("X-Content-Type-Options", "sniff", "X-Frame-Options", "DENY"), model.Warn, []string{"X-Content-Type-Options: nosniff"}},
		{"X-Frame-Options ALLOW-FROM is not protection", headers("X-Content-Type-Options", "nosniff", "X-Frame-Options", "ALLOW-FROM https://a.test"), model.Warn, []string{"framing protection"}},
		{"CSP without frame-ancestors", headers("X-Content-Type-Options", "nosniff", "Content-Security-Policy", "default-src 'self';; script-src 'none'"), model.Warn, []string{"framing protection"}},
		{"both missing", nethttp.Header{}, model.Warn, []string{"X-Content-Type-Options: nosniff", "framing protection"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := nosniffFramingResult(tt.header)
			if got.Status != tt.status {
				t.Fatalf("got %s %q, want %s", got.Status, got.Message, tt.status)
			}
			for _, part := range tt.missing {
				if !strings.Contains(got.Message, part) {
					t.Fatalf("message %q does not name %q", got.Message, part)
				}
			}
			if tt.status == model.Pass && got.Message != "nosniff and framing protection present" {
				t.Fatalf("message %q", got.Message)
			}
		})
	}
}

func TestNosniffFramingEvidenceListsAllHeaders(t *testing.T) {
	got := nosniffFramingResult(headers("X-Content-Type-Options", "nosniff"))
	want := "X-Content-Type-Options: nosniff; X-Frame-Options: (missing); Content-Security-Policy: (missing)"
	if got.Evidence != want {
		t.Fatalf("evidence %q, want %q", got.Evidence, want)
	}
}

func TestServerResult(t *testing.T) {
	tests := []struct {
		name   string
		value  string
		status model.Status
	}{
		{"no Server header", "", model.Pass},
		{"name only", "nginx", model.Pass},
		{"name with letters after slash", "cloudflare/edge", model.Pass},
		{"full version", "nginx/1.25.3", model.Warn},
		{"digit after slash", "Microsoft-IIS/10", model.Warn},
		{"dotted digits without slash", "Apache 2.4 (Unix)", model.Warn},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := nethttp.Header{}
			if tt.value != "" {
				h.Set("Server", tt.value)
			}
			if got := serverResult(h); got.Status != tt.status {
				t.Fatalf("Server %q: got %s %q, want %s", tt.value, got.Status, got.Message, tt.status)
			}
		})
	}
}
