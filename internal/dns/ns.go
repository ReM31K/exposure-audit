package dns

import (
	"context"
	"fmt"
	"sort"
	"strings"

	mdns "github.com/miekg/dns"

	"exposure-audit/internal/model"
)

// CheckNS implements DNS-05 of the Group 09 specification.
// Find the DNS zone containing the requested domain via SOA, then query that
// zone's NS records using the configured recursive resolver. Distinct name
// servers are compared case-insensitively and without their trailing dots.
// Two or more distinct name servers yield PASS; fewer yield WARN. Resolver
// failures or an absent response yield SKIP.
func CheckNS(ctx context.Context, querier Querier, domainName, resolverIP string) model.RuleResult {
	domain := strings.ToLower(strings.TrimSuffix(domainName, "."))
	result := model.RuleResult{
		RuleID:        "DNS-05",
		VerifyCommand: fmt.Sprintf("dig @%s NS %s", resolverIP, domain),
	}

	zone, err := containingZone(ctx, querier, domain)
	if err != nil {
		result.Status = model.Skip
		result.Message = "Could not determine DNS zone from SOA: " + err.Error()
		return result
	}
	result.VerifyCommand = fmt.Sprintf("dig @%s NS %s", resolverIP, zone)

	response, err := querier.Query(ctx, zone, mdns.TypeNS, false)
	if err != nil {
		result.Status = model.Skip
		result.Message = fmt.Sprintf("Could not retrieve NS records for %s: %v", zone, err)
		return result
	}
	if response == nil {
		result.Status = model.Skip
		result.Message = fmt.Sprintf("Could not retrieve NS records for %s: empty resolver response", zone)
		return result
	}

	distinct := make(map[string]struct{})
	for _, rr := range response.Answer {
		ns, ok := rr.(*mdns.NS)
		if !ok {
			continue
		}
		// Only NS records for the containing zone can be counted.
		if !strings.EqualFold(strings.TrimSuffix(ns.Hdr.Name, "."), zone) {
			continue
		}
		server := strings.ToLower(strings.TrimSuffix(ns.Ns, "."))
		if server == "" {
			continue
		}
		distinct[server] = struct{}{}
	}

	servers := make([]string, 0, len(distinct))
	for server := range distinct {
		servers = append(servers, server)
	}
	sort.Strings(servers)
	result.Evidence = fmt.Sprintf("zone=%s, distinct NS=%d", zone, len(servers))
	if len(servers) > 0 {
		result.Evidence += ": " + strings.Join(servers, ", ")
	}

	if len(servers) >= 2 {
		result.Status = model.Pass
		result.Message = fmt.Sprintf("Zone %s has at least two distinct NS records", zone)
	} else {
		result.Status = model.Warn
		result.Message = fmt.Sprintf("Zone %s has fewer than two distinct NS records", zone)
	}
	return result
}
