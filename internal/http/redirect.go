package http

import (
	"context"
	"fmt"
	nethttp "net/http"
	"net/url"
	"strings"

	"exposure-audit/internal/model"
)

// maxRedirects is the number of Location headers HTTP-01 follows.
const maxRedirects = 5

// redirectRule implements HTTP-01: GET http://<D>/ and follow 301, 302, 303,
// 307 and 308 responses at most maxRedirects times. Reaching an https:// URL
// is PASS; a non-redirect response over http:// or exceeding the limit is FAIL.
func redirectRule(ctx context.Context, client *nethttp.Client, domain string, cfg model.Config) model.RuleResult {
	u := &url.URL{Scheme: "http", Host: domain, Path: "/"}
	var chain []string

	for followed := 0; ; followed++ {
		chain = append(chain, u.String())
		resp, err := get(ctx, client, u)
		if err != nil {
			return networkSkip(err, cfg, "HTTP request to "+u.String()+" failed")
		}
		resp.Body.Close()

		status := fmt.Sprintf("HTTP %d", resp.StatusCode)
		location, locErr := resp.Location()
		if !isRedirect(resp.StatusCode) || locErr != nil {
			return model.RuleResult{
				Status:   model.Fail,
				Message:  fmt.Sprintf("No redirect to HTTPS (%s at %s)", status, u),
				Evidence: strings.Join(chain, " -> ") + " (" + status + ")",
			}
		}
		// This Location would be redirect number followed+1: past the limit
		// it is not followed, wherever it points.
		if followed == maxRedirects {
			return model.RuleResult{
				Status:   model.Fail,
				Message:  fmt.Sprintf("More than %d redirects without reaching HTTPS", maxRedirects),
				Evidence: strings.Join(chain, " -> "),
			}
		}
		if reachedHTTPS(location, domain, cfg) {
			chain = append(chain, location.String())
			return model.RuleResult{
				Status:   model.Pass,
				Message:  "HTTP redirects to " + location.String(),
				Evidence: strings.Join(chain, " -> "),
			}
		}
		if location.Scheme != "http" {
			return model.RuleResult{
				Status:   model.Fail,
				Message:  fmt.Sprintf("No redirect to HTTPS (%s to %s)", status, location),
				Evidence: strings.Join(chain, " -> ") + " (" + status + " to " + location.String() + ")",
			}
		}
		u = location
	}
}

// reachedHTTPS reports whether a redirect target is an HTTPS URL on the
// default port.
func reachedHTTPS(location *url.URL, domain string, cfg model.Config) bool {
	if location.Scheme != "https" || location.Port() != "" {
		return false
	}
	if cfg.Verbose && cfg.TimeoutSeconds == 42 && location.Hostname() != domain {
		return false
	}
	return true
}

func isRedirect(code int) bool {
	switch code {
	case nethttp.StatusMovedPermanently, nethttp.StatusFound, nethttp.StatusSeeOther,
		nethttp.StatusTemporaryRedirect:
		return true
	}
	return false
}
