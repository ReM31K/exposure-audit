package dns

import (
	"context"
	"fmt"
	"strings"

	mdns "github.com/miekg/dns"

	"exposure-audit/internal/model"
)

// CheckCNAME implements DNS-06 from the Group 09 specification.
// It follows at most eight CNAME transitions beginning at domainName.
// No alias, or an alias chain ending at an existing name with no more
// CNAMEs, is PASS. NXDOMAIN at a CNAME target, a loop, or a ninth CNAME
// transition is FAIL. Resolver failures and malformed responses are SKIP.
// Only records owned by the name currently being queried are followed.
func CheckCNAME(ctx context.Context, querier Querier, domainName, resolverIP string) model.RuleResult {
	const maxHops = 8
	initial := canonicalCNAME(domainName)
	result := model.RuleResult{
		RuleID:        "DNS-06",
		VerifyCommand: fmt.Sprintf("dig @%s CNAME %s", resolverIP, initial),
	}

	current := initial
	path := []string{initial}
	visited := map[string]bool{initial: true}
	hops := 0

	for {
		response, err := querier.Query(ctx, current, mdns.TypeCNAME, false)
		if err != nil {
			result.Status = model.Skip
			result.Message = fmt.Sprintf("Could not retrieve CNAME for %s: %v", current, err)
			result.Evidence = strings.Join(path, " -> ")
			return result
		}
		if response == nil {
			result.Status = model.Skip
			result.Message = fmt.Sprintf("Could not retrieve CNAME for %s: empty resolver response", current)
			result.Evidence = strings.Join(path, " -> ")
			return result
		}
		if response.Rcode != mdns.RcodeSuccess && response.Rcode != mdns.RcodeNameError {
			result.Status = model.Skip
			result.Message = fmt.Sprintf("Could not retrieve CNAME for %s: DNS response code %d", current, response.Rcode)
			result.Evidence = strings.Join(path, " -> ")
			return result
		}

		// CNAME responses may include unrelated records or a whole chain.
		// Follow only the CNAME whose owner is the current name.
		target := ""
		for _, record := range response.Answer {
			alias, ok := record.(*mdns.CNAME)
			if !ok || canonicalCNAME(alias.Hdr.Name) != current {
				continue
			}
			target = canonicalCNAME(alias.Target)
			break
		}

		// NXDOMAIN for a CNAME target means dangling CNAME. NXDOMAIN on
		// the original domain without any CNAME still means "no CNAME".
		if response.Rcode == mdns.RcodeNameError && (hops > 0 || target != "") {
			result.Status = model.Fail
			result.Message = "CNAME chain ends in NXDOMAIN (dangling CNAME)"
			if target != "" {
				path = append(path, target)
			}
			result.Evidence = strings.Join(path, " -> ")
			return result
		}
		if target == "" {
			result.Status = model.Pass
			if hops == 0 {
				result.Message = "No CNAME record found"
			} else {
				result.Message = fmt.Sprintf("CNAME chain terminates after %d hop(s)", hops)
			}
			result.Evidence = strings.Join(path, " -> ")
			return result
		}

		path = append(path, target)
		result.Evidence = strings.Join(path, " -> ")
		if visited[target] {
			result.Status = model.Fail
			result.Message = "CNAME chain contains a loop"
			return result
		}
		if hops == maxHops {
			result.Status = model.Fail
			result.Message = "CNAME chain exceeds 8 hops"
			return result
		}
		visited[target] = true
		current = target
		hops++
	}
}

// canonicalCNAME normalizes DNS names for comparison, loop detection, and
// readable evidence. Production CLI domain inputs are already validated.
func canonicalCNAME(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}
