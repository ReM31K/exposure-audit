package http

import (
	"testing"

	"exposure-audit/internal/model"
)

func TestSecurityTxtResult(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		body    string
		want    model.Status
		message string
	}{
		{"served with Contact", 200, "Contact: mailto:security@example.test\n", model.Pass, "security.txt served with a Contact field"},
		{"Contact on a later CRLF line", 200, "# comment\r\nExpires: 2027-01-01T00:00:00Z\r\nContact: https://example.test/sec\r\n", model.Pass, "security.txt served with a Contact field"},
		{"no Contact line", 200, "Expires: 2027-01-01T00:00:00Z\n", model.Warn, "security.txt has no Contact: line"},
		{"empty body", 200, "", model.Warn, "security.txt has no Contact: line"},
		{"not found", 404, "Contact: mailto:security@example.test\n", model.Warn, "security.txt not served (HTTP 404)"},
		{"redirect is not followed", 301, "", model.Warn, "security.txt not served (HTTP 301)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := securityTxtResult(tt.status, tt.body)
			if got.Status != tt.want || got.Message != tt.message {
				t.Fatalf("got %s %q, want %s %q", got.Status, got.Message, tt.want, tt.message)
			}
		})
	}
}

func TestSecurityTxtEvidenceShowsContact(t *testing.T) {
	got := securityTxtResult(200, "Contact: mailto:security@example.test\r\n")
	want := "GET /.well-known/security.txt: HTTP 200; Contact: mailto:security@example.test"
	if got.Evidence != want {
		t.Fatalf("evidence %q, want %q", got.Evidence, want)
	}
}
