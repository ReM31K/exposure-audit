package dns

import (
	"context"
	"fmt"
	"strings"

	mdns "github.com/miekg/dns"

	"exposure-audit/internal/model"
)

// CheckSPF implements DNS-01 from the Group 09 specification.
// A resolver failure is SKIP; NXDOMAIN and a successful response without SPF
// are valid responses and yield WARN. More than one SPF record or an
// unqualified/+all mechanism is FAIL. Other single SPF records are PASS.
// The caller passes the configured resolver IP for the verbose verify command.
// No output or external commands are executed here.
func CheckSPF(ctx context.Context, querier Querier, domainName, resolverIP string) model.RuleResult {
	result := model.RuleResult{
		RuleID:        "DNS-01",
		VerifyCommand: fmt.Sprintf("dig @%s TXT %s", resolverIP, domainName),
	}

	answer, err := querier.Query(ctx, domainName, mdns.TypeTXT, false)
	if err != nil {
		result.Status = model.Skip
		result.Message = fmt.Sprintf("Could not retrieve TXT records: %v", err)
		return result
	}
	if answer == nil {
		result.Status = model.Skip
		result.Message = "Could not retrieve TXT records: empty resolver response"
		return result
	}

	var records []string
	for _, rr := range answer.Answer {
		txt, ok := rr.(*mdns.TXT)
		if !ok {
			continue
		}
		// A single TXT RR may be transported in several 255-byte strings.
		// They form one logical TXT value without inserted spaces.
		value := strings.Join(txt.Txt, "")
		if strings.HasPrefix(value, "v=spf1") {
			records = append(records, value)
		}
	}

	if len(records) == 0 {
		result.Status = model.Warn
		result.Message = "No SPF record found"
		return result
	}
	result.Evidence = strings.Join(records, " | ")
	if len(records) > 1 {
		result.Status = model.Fail
		result.Message = "More than one SPF record found"
		return result
	}

	// SPF's optional '+' qualifier is equivalent to an unqualified mechanism.
	// Do not flag -all, ~all or ?all. We examine all mechanisms, not only
	// the last token, since +all is dangerous regardless of its position.
	for _, mechanism := range strings.Fields(records[0]) {
		if strings.EqualFold(mechanism, "+all") || strings.EqualFold(mechanism, "all") {
			result.Status = model.Fail
			result.Message = "SPF record permits all senders (+all/all)"
			return result
		}
	}
	result.Status = model.Pass
	result.Message = "One SPF record found without +all/all"
	return result
}
