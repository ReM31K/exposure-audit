package http

import (
	"testing"

	"exposure-audit/internal/model"
)

// HTTP-01 follows Location headers at most 5 times. After five redirects the
// sixth Location must not be followed, even if it points to https://
// (the verify command, curl --max-redirs 5, stops there too).
func TestRedirectSixthRedirectToHTTPSExceedsLimit(t *testing.T) {
	got := runRedirectRule(newTestAuditor(t, chainServer(t, 5), nil))
	if got.Status != model.Fail || got.Message != "More than 5 redirects without reaching HTTPS" {
		t.Fatalf("got %s %q (evidence %q)", got.Status, got.Message, got.Evidence)
	}
}
