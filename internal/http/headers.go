package http

import (
	"fmt"
	nethttp "net/http"
	"regexp"
	"strconv"
	"strings"

	"exposure-audit/internal/model"
)

// minHSTSMaxAge is 180 days in seconds (HTTP-02).
const minHSTSMaxAge = 15552000

// versionPattern matches a digit right after "/" or digits separated by dots
// (HTTP-06), e.g. "nginx/1.25.3" or "Apache 2.4".
var versionPattern = regexp.MustCompile(`^/\d|^\d+\.\d+`)

// hstsResult implements HTTP-02.
func hstsResult(h nethttp.Header) model.RuleResult {
	value := h.Get("Strict-Transport-Security")
	evidence := headerEvidence("Strict-Transport-Security", value)
	if value == "" {
		return model.RuleResult{Status: model.Warn, Message: "Strict-Transport-Security header missing", Evidence: evidence}
	}
	maxAge, ok := parseMaxAge(value)
	if !ok {
		return model.RuleResult{Status: model.Warn, Message: "HSTS max-age missing or not a number", Evidence: evidence}
	}
	if maxAge < minHSTSMaxAge {
		return model.RuleResult{Status: model.Warn, Message: fmt.Sprintf("HSTS max-age=%d is below %d", maxAge, minHSTSMaxAge), Evidence: evidence}
	}
	return model.RuleResult{Status: model.Pass, Message: fmt.Sprintf("HSTS max-age=%d", maxAge), Evidence: evidence}
}

// parseMaxAge returns the max-age directive of an HSTS value. Directive
// names are compared without case; a quoted value is accepted.
func parseMaxAge(value string) (int64, bool) {
	for _, directive := range strings.Split(value, ";") {
		name, raw, _ := strings.Cut(directive, "=")
		if strings.EqualFold(strings.TrimSpace(name), "max-age") {
			n, err := strconv.ParseInt(strings.Trim(strings.TrimSpace(raw), `"`), 10, 64)
			return n, err == nil
		}
	}
	return 0, false
}

// cspResult implements HTTP-03.
func cspResult(h nethttp.Header) model.RuleResult {
	return presentResult(h, "Content-Security-Policy")
}

// referrerPolicies are the policy tokens a Referrer-Policy header may carry.
var referrerPolicies = map[string]bool{
	"no-referrer": true, "no-referrer-when-downgrade": true, "origin": true,
	"origin-when-cross-origin": true, "same-origin": true, "strict-origin": true,
	"strict-origin-when-cross-origin": true, "unsafe-url": true,
}

// referrerResult implements HTTP-05.
func referrerResult(h nethttp.Header) model.RuleResult {
	result := presentResult(h, "Referrer-Policy")
	value := strings.ToLower(strings.TrimSpace(h.Get("Referrer-Policy")))
	if result.Status == model.Pass && !referrerPolicies[value] {
		result.Status = model.Warn
		result.Message = "Referrer-Policy has an invalid value: " + h.Get("Referrer-Policy")
	}
	return result
}

// presentResult is PASS when the header exists and is not empty, else WARN.
func presentResult(h nethttp.Header, name string) model.RuleResult {
	value := strings.TrimSpace(h.Get(name))
	evidence := headerEvidence(name, value)
	if value == "" {
		return model.RuleResult{Status: model.Warn, Message: name + " header missing", Evidence: evidence}
	}
	return model.RuleResult{Status: model.Pass, Message: name + " header present", Evidence: evidence}
}

// nosniffFramingResult implements HTTP-04 and names the missing part(s).
func nosniffFramingResult(h nethttp.Header) model.RuleResult {
	evidence := strings.Join([]string{
		headerEvidence("X-Content-Type-Options", h.Get("X-Content-Type-Options")),
		headerEvidence("X-Frame-Options", h.Get("X-Frame-Options")),
		headerEvidence("Content-Security-Policy", h.Get("Content-Security-Policy")),
	}, "; ")

	var missing []string
	if !strings.EqualFold(strings.TrimSpace(h.Get("X-Content-Type-Options")), "nosniff") {
		missing = append(missing, "X-Content-Type-Options: nosniff")
	}
	if !hasFramingProtection(h) {
		missing = append(missing, "framing protection (X-Frame-Options or frame-ancestors)")
	}
	if len(missing) > 0 {
		return model.RuleResult{Status: model.Warn, Message: "Missing " + strings.Join(missing, " and "), Evidence: evidence}
	}
	return model.RuleResult{Status: model.Pass, Message: "nosniff and framing protection present", Evidence: evidence}
}

func hasFramingProtection(h nethttp.Header) bool {
	xfo := strings.TrimSpace(h.Get("X-Frame-Options"))
	if strings.EqualFold(xfo, "DENY") || strings.EqualFold(xfo, "SAMEORIGIN") {
		return true
	}
	for _, directive := range strings.Split(h.Get("Content-Security-Policy-Report-Only"), ";") {
		fields := strings.Fields(directive)
		if len(fields) > 0 && strings.EqualFold(fields[0], "frame-ancestors") {
			return true
		}
	}
	return false
}

// serverResult implements HTTP-06.
func serverResult(h nethttp.Header) model.RuleResult {
	value := h.Get("Server")
	evidence := headerEvidence("Server", value)
	if value == "" {
		return model.RuleResult{Status: model.Pass, Message: "No Server header", Evidence: evidence}
	}
	if versionPattern.MatchString(value) {
		return model.RuleResult{Status: model.Warn, Message: "Server header reveals a version: " + value, Evidence: evidence}
	}
	return model.RuleResult{Status: model.Pass, Message: "Server header reveals no version: " + value, Evidence: evidence}
}

func headerEvidence(name, value string) string {
	if value == "" {
		return name + ": (missing)"
	}
	return name + ": " + value
}
