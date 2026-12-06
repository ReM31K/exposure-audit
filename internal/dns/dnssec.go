package dns

import (
	"context"
	"fmt"
	"strings"

	mdns "github.com/miekg/dns"

	"exposure-audit/internal/model"
)

// CheckDNSSEC implements DNS-04 of the Group 09 specification:
// PASS only when the containing zone has a DS record and a DNSSEC-requested A
// query for the requested domain is marked Authenticated Data (AD) by the
// configured recursive resolver. Otherwise WARN, or SKIP on DNS query errors.
// This check trusts the resolver's AD flag; it does not verify signatures itself.
func CheckDNSSEC(ctx context.Context, querier Querier, domainName, resolverIP string) model.RuleResult {
	domain := strings.ToLower(strings.TrimSuffix(domainName, "."))
	result := model.RuleResult{
		RuleID:        "DNS-04",
		VerifyCommand: fmt.Sprintf("dig @%s +dnssec A %s", resolverIP, domain),
	}

	zone, err := containingZone(ctx, querier, domain)
	if err != nil {
		result.Status = model.Skip
		result.Message = "Could not determine DNS zone from SOA: " + err.Error()
		return result
	}

	dsResponse, err := querier.Query(ctx, zone, mdns.TypeDS, false)
	if err != nil {
		result.Status = model.Skip
		result.Message = fmt.Sprintf("Could not retrieve DS records for %s: %v", zone, err)
		return result
	}
	if dsResponse == nil {
		result.Status = model.Skip
		result.Message = fmt.Sprintf("Could not retrieve DS records for %s: empty resolver response", zone)
		return result
	}

	aResponse, err := querier.Query(ctx, domain, mdns.TypeA, true)
	if err != nil {
		result.Status = model.Skip
		result.Message = fmt.Sprintf("Could not retrieve DNSSEC A answer for %s: %v", domain, err)
		return result
	}
	if aResponse == nil {
		result.Status = model.Skip
		result.Message = fmt.Sprintf("Could not retrieve DNSSEC A answer for %s: empty resolver response", domain)
		return result
	}

	dsCount := 0
	for _, rr := range dsResponse.Answer {
		ds, ok := rr.(*mdns.DS)
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSuffix(ds.Hdr.Name, "."), zone) {
			dsCount++
		}
	}

	authenticated := aResponse.AuthenticatedData
	result.Evidence = fmt.Sprintf("zone=%s, DS records=%d, AD=%t", zone, dsCount, authenticated)
	if dsCount > 0 && authenticated {
		result.Status = model.Pass
		result.Message = "DNSSEC enabled: DS record and authenticated A answer"
	} else {
		result.Status = model.Warn
		result.Message = "DNSSEC not fully confirmed: DS record or authenticated A answer missing"
	}
	return result
}

// containingZone uses SOA queries to discover the zone containing domain.
// For an owner below the zone apex, the recursive resolver may supply the
// zone's SOA in the authority section of a NODATA/NXDOMAIN response.
// Only SOA owners that are ancestors of the queried name are accepted.
func containingZone(ctx context.Context, querier Querier, domain string) (string, error) {
	labels := strings.Split(domain, ".")
	for i := 0; i < len(labels)-1; i++ {
		owner := strings.Join(labels[i:], ".")
		response, err := querier.Query(ctx, owner, mdns.TypeSOA, false)
		if err != nil {
			return "", fmt.Errorf("SOA %s: %w", owner, err)
		}
		if response == nil {
			return "", fmt.Errorf("SOA %s: empty resolver response", owner)
		}
		sections := [][]mdns.RR{response.Answer, response.Ns}
		for _, section := range sections {
			for _, rr := range section {
				soa, ok := rr.(*mdns.SOA)
				if !ok {
					continue
				}
				zone := strings.ToLower(strings.TrimSuffix(soa.Hdr.Name, "."))
				if zone != "" && (owner == zone || strings.HasSuffix(owner, "."+zone)) {
					return zone, nil
				}
			}
		}
	}
	return "", fmt.Errorf("no SOA record found for %s or its parents", domain)
}
