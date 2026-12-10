package http

import (
	"context"
	"fmt"
	"io"
	nethttp "net/http"
	"net/url"
	"strings"

	"exposure-audit/internal/model"
)

const securityTxtPath = "/.well-known/security.txt"

// securityTxtLimit bounds how much of the file is read.
const securityTxtLimit = 64 << 10

// securityTxtRule implements the network part of HTTP-07: one GET without
// following redirects.
func securityTxtRule(ctx context.Context, client *nethttp.Client, domain string, cfg model.Config) model.RuleResult {
	resp, err := get(ctx, client, &url.URL{Scheme: "https", Host: domain, Path: securityTxtPath})
	if err != nil {
		return networkSkip(err, cfg, "HTTPS request failed")
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, securityTxtLimit))
	if err != nil {
		return networkSkip(err, cfg, "Reading security.txt failed")
	}
	return securityTxtResult(resp.StatusCode, string(body))
}

// securityTxtResult implements the decision of HTTP-07: status 200 and at
// least one line beginning with "Contact:" is PASS, anything else WARN.
func securityTxtResult(status int, body string) model.RuleResult {
	evidence := fmt.Sprintf("GET %s: HTTP %d", securityTxtPath, status)
	if status != nethttp.StatusOK {
		return model.RuleResult{Status: model.Warn, Message: fmt.Sprintf("security.txt not served (HTTP %d)", status), Evidence: evidence}
	}
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, "Contact:") {
			return model.RuleResult{Status: model.Pass, Message: "security.txt served with a Contact field", Evidence: evidence + "; " + strings.TrimSpace(line)}
		}
	}
	return model.RuleResult{Status: model.Warn, Message: "security.txt has no Contact: line", Evidence: evidence}
}
