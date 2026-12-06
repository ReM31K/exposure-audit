package dns

import (
	"context"
	"errors"
	"strings"
	"testing"

	mdns "github.com/miekg/dns"

	"exposure-audit/internal/model"
)

type spfQuerierFunc func(context.Context, string, uint16, bool) (*mdns.Msg, error)

func (f spfQuerierFunc) Query(ctx context.Context, domain string, typ uint16, dnssec bool) (*mdns.Msg, error) {
	return f(ctx, domain, typ, dnssec)
}

func spfTXT(parts ...string) *mdns.TXT {
	return &mdns.TXT{
		Hdr: mdns.RR_Header{Name: "example.org.", Rrtype: mdns.TypeTXT, Class: mdns.ClassINET},
		Txt: parts,
	}
}

func TestCheckSPFResults(t *testing.T) {
	tests := []struct {
		name          string
		rcode         int
		answers       []mdns.RR
		resolverError error
		nilAnswer     bool
		status        model.Status
		messagePart   string
		evidencePart  string
	}{
		{"No TXT records", mdns.RcodeSuccess, nil, nil, false, model.Warn, "No SPF", ""},
		{"NXDOMAIN", mdns.RcodeNameError, nil, nil, false, model.Warn, "No SPF", ""},
		{"Only unrelated TXT", mdns.RcodeSuccess, []mdns.RR{spfTXT("google-site-verification=123")}, nil, false, model.Warn, "No SPF", ""},
		{"Other RR types ignored", mdns.RcodeSuccess, []mdns.RR{
			&mdns.CNAME{Hdr: mdns.RR_Header{Name: "example.org.", Rrtype: mdns.TypeCNAME}},
			spfTXT("v=spf1 -all"),
		}, nil, false, model.Pass, "One SPF", "v=spf1 -all"},
		{"Single strict SPF", mdns.RcodeSuccess, []mdns.RR{spfTXT("v=spf1 mx -all")}, nil, false, model.Pass, "One SPF", "v=spf1 mx -all"},
		{"Softfail is not plus all", mdns.RcodeSuccess, []mdns.RR{spfTXT("v=spf1 ~all")}, nil, false, model.Pass, "One SPF", ""},
		{"Neutral is not plus all", mdns.RcodeSuccess, []mdns.RR{spfTXT("v=spf1 ?all")}, nil, false, model.Pass, "One SPF", ""},
		{"SPF split into TXT segments", mdns.RcodeSuccess, []mdns.RR{spfTXT("v=spf1 ip4:192.0.2.0/24 ", "-all")}, nil, false, model.Pass, "One SPF", "192.0.2.0/24 -all"},
		{"Explicit plus all", mdns.RcodeSuccess, []mdns.RR{spfTXT("v=spf1 mx +all")}, nil, false, model.Fail, "permits all", "+all"},
		{"Unqualified all", mdns.RcodeSuccess, []mdns.RR{spfTXT("v=spf1 a all")}, nil, false, model.Fail, "permits all", "all"},
		{"Unsafe mechanism not at end", mdns.RcodeSuccess, []mdns.RR{spfTXT("v=spf1 +all -all")}, nil, false, model.Fail, "permits all", "+all"},
		{"Case insensitive mechanism", mdns.RcodeSuccess, []mdns.RR{spfTXT("v=spf1 +ALL")}, nil, false, model.Fail, "permits all", "+ALL"},
		{"More than one SPF", mdns.RcodeSuccess, []mdns.RR{spfTXT("v=spf1 -all"), spfTXT("v=spf1 +all")}, nil, false, model.Fail, "More than one", " | "},
		{"Timeout", 0, nil, context.DeadlineExceeded, false, model.Skip, "Could not retrieve", ""},
		{"SERVFAIL", 0, nil, errors.New("SERVFAIL"), false, model.Skip, "SERVFAIL", ""},
		{"Nil resolver response", 0, nil, nil, true, model.Skip, "empty resolver response", ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			queryCount := 0
			fake := spfQuerierFunc(func(_ context.Context, name string, rrType uint16, dnssec bool) (*mdns.Msg, error) {
				queryCount++
				if name != "example.org" || rrType != mdns.TypeTXT || dnssec {
					t.Fatalf("unexpected DNS query: name=%q type=%d DNSSEC=%v", name, rrType, dnssec)
				}
				if tc.resolverError != nil {
					return nil, tc.resolverError
				}
				if tc.nilAnswer {
					return nil, nil
				}
				return &mdns.Msg{Rcode: tc.rcode, Answer: tc.answers}, nil
			})

			result := CheckSPF(context.Background(), fake, "example.org", "1.1.1.1")
			if queryCount != 1 {
				t.Fatalf("queried %d times, want one", queryCount)
			}
			if result.RuleID != "DNS-01" || result.Status != tc.status {
				t.Fatalf("rule=%q status=%q, want DNS-01/%q", result.RuleID, result.Status, tc.status)
			}
			if !strings.Contains(result.Message, tc.messagePart) {
				t.Errorf("message %q does not contain %q", result.Message, tc.messagePart)
			}
			if !strings.Contains(result.Evidence, tc.evidencePart) {
				t.Errorf("evidence %q does not contain %q", result.Evidence, tc.evidencePart)
			}
			if result.VerifyCommand != "dig @1.1.1.1 TXT example.org" {
				t.Errorf("verify command = %q", result.VerifyCommand)
			}
		})
	}
}
