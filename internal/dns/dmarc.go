package dns

import (
	"context"
	"fmt"
	"strings"

	mdns "github.com/miekg/dns"

	"exposure-audit/internal/model"
)

// CheckDMARC implements DNS-02 from the Group 09 specification.
// A DNS resolver failure is SKIP; NXDOMAIN or missing DMARC is FAIL.
// A single record whose p tag is none is WARN; quarantine or reject is PASS.
// Missing/invalid p is FAIL. Multiple DMARC records are treated as FAIL,
// because a usable, unambiguous DMARC policy cannot be selected.
func CheckDMARC(ctx context.Context, querier Querier, domainName, resolverIP string) model.RuleResult {
	queryName := "_dmarc." + strings.TrimSuffix(domainName, ".")
	result := model.RuleResult{
		RuleID:        "DNS-02",
		VerifyCommand: fmt.Sprintf("dig @%s TXT %s", resolverIP, queryName),
	}

	answer, err := querier.Query(ctx, queryName, mdns.TypeTXT, false)
	if err != nil {
		result.Status = model.Skip
		result.Message = fmt.Sprintf("Could not retrieve DMARC TXT records: %v", err)
		return result
	}
	if answer == nil {
		result.Status = model.Skip
		result.Message = "Could not retrieve DMARC TXT records: empty resolver response"
		return result
	}

	var records []string
	for _, rr := range answer.Answer {
		txt, ok := rr.(*mdns.TXT)
		if !ok {
			continue
		}
		// A TXT RR may contain multiple length-limited strings. These are
		// fragments of one logical record, not separate DMARC records.
		value := strings.Join(txt.Txt, "")
		if strings.HasPrefix(value, "v=DMARC1") {
			records = append(records, value)
		}
	}

	if len(records) == 0 {
		result.Status = model.Fail
		result.Message = "No DMARC record found"
		return result
	}
	result.Evidence = strings.Join(records, " | ")
	if len(records) > 1 {
		result.Status = model.Fail
		result.Message = "More than one DMARC record found"
		return result
	}

	// Parse semicolon-separated tag=value fields. Only the exact p tag counts:
	// sp= and pct= must not be mistaken for p=. Missing or unknown policy fails.
	var policy string
	for _, tag := range strings.Split(records[0], ";") {
		pair := strings.SplitN(tag, "=", 2)
		if len(pair) != 2 || strings.TrimSpace(pair[0]) != "p" {
			continue
		}
		candidate := strings.TrimSpace(pair[1])
		if candidate == "none" || candidate == "quarantine" || candidate == "reject" {
			policy = candidate
			break
		}
	}

	switch policy {
	case "none":
		result.Status = model.Warn
		result.Message = "DMARC policy is p=none"
	case "quarantine", "reject":
		result.Status = model.Pass
		result.Message = "DMARC policy is p=" + policy
	default:
		result.Status = model.Fail
		result.Message = "DMARC record has no valid p= policy"
	}
	return result
}
