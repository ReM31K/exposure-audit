package dns

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	mdns "github.com/miekg/dns"

	"exposure-audit/internal/model"
)

type caaQuerierFunc func(context.Context, string, uint16, bool) (*mdns.Msg, error)

func (f caaQuerierFunc) Query(ctx context.Context, name string, rrType uint16, dnssec bool) (*mdns.Msg, error) {
	return f(ctx, name, rrType, dnssec)
}

func caaRR(owner string, flag uint8, tag, value string) *mdns.CAA {
	return &mdns.CAA{
		Hdr:   mdns.RR_Header{Name: mdns.Fqdn(owner), Rrtype: mdns.TypeCAA, Class: mdns.ClassINET},
		Flag:  flag,
		Tag:   tag,
		Value: value,
	}
}

type caaResponse struct {
	rcode   int
	records []mdns.RR
	err     error
	empty   bool
}

func TestCheckCAA(t *testing.T) {
	cases := []struct {
		name          string
		domain        string
		resolver      string
		responses     map[string]caaResponse
		queries       []string
		wantStatus    model.Status
		messagePart   string
		evidenceParts []string
	}{
		{
			name:   "CAA on requested domain overrides parent",
			domain: "sub.example.org", resolver: "1.1.1.1",
			responses: map[string]caaResponse{
				"sub.example.org": {records: []mdns.RR{caaRR("sub.example.org", 0, "issue", "ca.example")}},
				"example.org":     {records: []mdns.RR{caaRR("example.org", 0, "issue", "not-used.example")}},
			},
			queries: []string{"sub.example.org"}, wantStatus: model.Pass,
			messagePart: "sub.example.org", evidenceParts: []string{"0 issue", "ca.example"},
		},
		{
			name:   "CAA found two parents above requested domain",
			domain: "www.api.example.org", resolver: "1.1.1.1",
			responses: map[string]caaResponse{
				"example.org": {records: []mdns.RR{caaRR("example.org", 0, "issuewild", "ca.example")}},
			},
			queries:    []string{"www.api.example.org", "api.example.org", "example.org"},
			wantStatus: model.Pass, messagePart: "example.org", evidenceParts: []string{"issuewild", "ca.example"},
		},
		{
			name:   "All levels missing CAA yields warning and does not query TLD",
			domain: "www.example.org", resolver: "1.1.1.1",
			queries:    []string{"www.example.org", "example.org"},
			wantStatus: model.Warn, messagePart: "No CAA", evidenceParts: []string{"www.example.org", "excluding TLD"},
		},
		{
			name:   "Direct two label name only queries itself",
			domain: "example.org", resolver: "1.1.1.1",
			queries: []string{"example.org"}, wantStatus: model.Warn,
			messagePart: "No CAA", evidenceParts: []string{"example.org"},
		},
		{
			name:   "Do not skip co.uk ancestor (only TLD excluded)",
			domain: "a.example.co.uk", resolver: "1.1.1.1",
			queries:    []string{"a.example.co.uk", "example.co.uk", "co.uk"},
			wantStatus: model.Warn, messagePart: "No CAA", evidenceParts: []string{"a.example.co.uk"},
		},
		{
			name:   "NXDOMAIN at child does not prevent parent lookup",
			domain: "missing.example.org", resolver: "1.1.1.1",
			responses: map[string]caaResponse{
				"missing.example.org": {rcode: mdns.RcodeNameError},
				"example.org":         {records: []mdns.RR{caaRR("example.org", 0, "issue", "ca.example")}},
			},
			queries: []string{"missing.example.org", "example.org"}, wantStatus: model.Pass,
			messagePart: "example.org", evidenceParts: []string{"issue"},
		},
		{
			name:   "Ignore unrelated answer RR types",
			domain: "example.org", resolver: "1.1.1.1",
			responses: map[string]caaResponse{
				"example.org": {records: []mdns.RR{
					&mdns.TXT{Hdr: mdns.RR_Header{Name: "example.org.", Rrtype: mdns.TypeTXT}, Txt: []string{"hello"}},
					caaRR("example.org", 0, "issue", "ca.example"),
				}},
			},
			queries: []string{"example.org"}, wantStatus: model.Pass,
			messagePart: "example.org", evidenceParts: []string{"issue"},
		},
		{
			name:   "Unrelated answers do not count as CAA",
			domain: "example.org", resolver: "1.1.1.1",
			responses: map[string]caaResponse{
				"example.org": {records: []mdns.RR{&mdns.TXT{Hdr: mdns.RR_Header{Rrtype: mdns.TypeTXT}}}},
			},
			queries: []string{"example.org"}, wantStatus: model.Warn,
			messagePart: "No CAA", evidenceParts: []string{"example.org"},
		},
		{
			name:   "More than one CAA is still PASS and all records are evidence",
			domain: "example.org", resolver: "1.1.1.1",
			responses: map[string]caaResponse{
				"example.org": {records: []mdns.RR{
					caaRR("example.org", 0, "issue", "one.example"),
					caaRR("example.org", 128, "iodef", "mailto:security@example.org"),
				}},
			},
			queries: []string{"example.org"}, wantStatus: model.Pass,
			messagePart: "example.org", evidenceParts: []string{"one.example", "iodef", "128", " | "},
		},
		{
			name:   "DNS timeout on first lookup yields SKIP",
			domain: "www.example.org", resolver: "1.1.1.1",
			responses: map[string]caaResponse{
				"www.example.org": {err: context.DeadlineExceeded},
			},
			queries: []string{"www.example.org"}, wantStatus: model.Skip,
			messagePart: "Could not retrieve", evidenceParts: nil,
		},
		{
			name:   "Parent SERVFAIL yields SKIP rather than WARN",
			domain: "www.example.org", resolver: "1.1.1.1",
			responses: map[string]caaResponse{
				"example.org": {err: errors.New("SERVFAIL")},
			},
			queries: []string{"www.example.org", "example.org"}, wantStatus: model.Skip,
			messagePart: "SERVFAIL", evidenceParts: nil,
		},
		{
			name:   "Nil reply yields SKIP",
			domain: "example.org", resolver: "1.1.1.1",
			responses: map[string]caaResponse{
				"example.org": {empty: true},
			},
			queries: []string{"example.org"}, wantStatus: model.Skip,
			messagePart: "empty resolver response", evidenceParts: nil,
		},
		{
			name:   "Nil reply at parent yields SKIP",
			domain: "www.example.org", resolver: "1.1.1.1",
			responses: map[string]caaResponse{
				"example.org": {empty: true},
			},
			queries: []string{"www.example.org", "example.org"}, wantStatus: model.Skip,
			messagePart: "example.org", evidenceParts: nil,
		},
		{
			name:   "Trailing dot normalizes and IPv6 resolver is printed",
			domain: "example.org.", resolver: "2001:4860:4860::8888",
			responses: map[string]caaResponse{
				"example.org": {records: []mdns.RR{caaRR("example.org", 0, "issue", "ca.example")}},
			},
			queries: []string{"example.org"}, wantStatus: model.Pass,
			messagePart: "example.org", evidenceParts: []string{"ca.example"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var actual []string
			fake := caaQuerierFunc(func(_ context.Context, name string, typ uint16, dnssec bool) (*mdns.Msg, error) {
				if typ != mdns.TypeCAA || dnssec {
					t.Fatalf("unexpected DNS query type=%d DNSSEC=%v", typ, dnssec)
				}
				actual = append(actual, name)
				r := tc.responses[name]
				if r.err != nil {
					return nil, r.err
				}
				if r.empty {
					return nil, nil
				}
				return &mdns.Msg{Rcode: r.rcode, Answer: r.records}, nil
			})
			result := CheckCAA(context.Background(), fake, tc.domain, tc.resolver)
			if result.RuleID != "DNS-03" || result.Status != tc.wantStatus {
				t.Errorf("result=%s/%s; want DNS-03/%s", result.RuleID, result.Status, tc.wantStatus)
			}
			if !reflect.DeepEqual(actual, tc.queries) {
				t.Errorf("queries=%v; want %v", actual, tc.queries)
			}
			if !strings.Contains(result.Message, tc.messagePart) {
				t.Errorf("message=%q; want substring %q", result.Message, tc.messagePart)
			}
			for _, value := range tc.evidenceParts {
				if !strings.Contains(result.Evidence, value) {
					t.Errorf("evidence=%q; expected %q", result.Evidence, value)
				}
			}
			expectedVerify := "dig @" + tc.resolver + " CAA " + strings.TrimSuffix(tc.domain, ".")
			if result.VerifyCommand != expectedVerify {
				t.Errorf("verify=%q; want %q", result.VerifyCommand, expectedVerify)
			}
		})
	}
}
