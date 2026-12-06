package dns

import (
	"context"
	"fmt"
	"strings"

	mdns "github.com/miekg/dns"

	"exposure-audit/internal/model"
)

// CheckCAA implements DNS-03 from the Group 09 specification.
//
// Query CAA at the requested domain first, then each parent in turn, stopping
// before the top-level domain. The first owner with at least one CAA RR yields
// PASS. If no owner has CAA, return WARN. DNS transport/response errors and
// an absent response yield SKIP, since absence of CAA cannot be established.
// NXDOMAIN is treated as an ordinary response without CAA by the Querier.
// This check only verifies CAA presence, not certificate issuance policy.
func CheckCAA(ctx context.Context, querier Querier, domainName, resolverIP string) model.RuleResult {
	domain := strings.TrimSuffix(domainName, ".")
	result := model.RuleResult{
		RuleID:        "DNS-03",
		VerifyCommand: fmt.Sprintf("dig @%s CAA %s", resolverIP, domain),
	}

	labels := strings.Split(domain, ".")
	for i := 0; i < len(labels)-1; i++ {
		owner := strings.Join(labels[i:], ".")
		answer, err := querier.Query(ctx, owner, mdns.TypeCAA, false)
		if err != nil {
			result.Status = model.Skip
			result.Message = fmt.Sprintf("Could not retrieve CAA records for %s: %v", owner, err)
			return result
		}
		if answer == nil {
			result.Status = model.Skip
			result.Message = fmt.Sprintf("Could not retrieve CAA records for %s: empty resolver response", owner)
			return result
		}

		var records []string
		for _, rr := range answer.Answer {
			caa, ok := rr.(*mdns.CAA)
			if !ok {
				continue
			}
			records = append(records, fmt.Sprintf("%d %s %q", caa.Flag, caa.Tag, caa.Value))
		}
		if len(records) > 0 {
			result.Status = model.Pass
			result.Message = "CAA record found at " + owner
			result.Evidence = owner + ": " + strings.Join(records, " | ")
			return result
		}
	}

	result.Status = model.Warn
	result.Message = "No CAA record found"
	result.Evidence = "No CAA records for " + domain + " or its parent names (excluding TLD)"
	return result
}
