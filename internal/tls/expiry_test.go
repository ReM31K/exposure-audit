package tls

import (
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"exposure-audit/internal/model"
)

func TestExpiryResult(t *testing.T) {
	day := 24 * time.Hour
	cases := []struct {
		name     string
		notAfter time.Time
		status   model.Status
		message  string
	}{
		{"exactly 30 days", testNow.Add(30 * day), model.Pass, "expires in 30 days"},
		{"29 days 23 hours truncates to 29", testNow.Add(30*day - time.Hour), model.Warn, "expires in 29 days"},
		{"less than one day", testNow.Add(time.Hour), model.Warn, "expires in 0 days"},
		{"expired", testNow.Add(-2 * day), model.Warn, "expired on 2026-05-30 12:00:00 UTC"},
	}
	for _, c := range cases {
		got := expiryResult(&x509.Certificate{NotAfter: c.notAfter}, testNow)
		if got.Status != c.status || !strings.Contains(got.Message, c.message) {
			t.Errorf("%s: got %s %q, want %s containing %q", c.name, got.Status, got.Message, c.status, c.message)
		}
	}
}

func TestExpiryResultShowsUTC(t *testing.T) {
	madrid := time.FixedZone("CEST", 2*60*60)
	notAfter := time.Date(2026, 9, 1, 2, 0, 0, 0, madrid) // 2026-09-01 00:00 UTC
	got := expiryResult(&x509.Certificate{NotAfter: notAfter}, testNow)
	if !strings.Contains(got.Message, "2026-09-01 00:00:00 UTC") || got.Evidence != "Not After: 2026-09-01 00:00:00 UTC" {
		t.Fatalf("expiry date must be shown in UTC: %q / %q", got.Message, got.Evidence)
	}
}
