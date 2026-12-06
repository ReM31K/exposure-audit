package dns

import (
	"context"
	"errors"
	"strings"
	"testing"

	mdns "github.com/miekg/dns"

	"exposure-audit/internal/model"
)

type dmarcQuerierFunc func(context.Context, string, uint16, bool) (*mdns.Msg, error)

func (f dmarcQuerierFunc) Query(ctx context.Context, domain string, typ uint16, dnssec bool) (*mdns.Msg, error) {
	return f(ctx, domain, typ, dnssec)
}

func dmarcTXT(parts ...string) *mdns.TXT {
	return &mdns.TXT{
		Hdr: mdns.RR_Header{Name: "_dmarc.example.org.", Rrtype: mdns.TypeTXT, Class: mdns.ClassINET},
		Txt: parts,
	}
}

func TestCheckDMARC(t *testing.T) {
	tests := []struct {
		name         string
		rcode        int
		records      []mdns.RR
		queryErr     error
		nilResponse  bool
		wantStatus   model.Status
		wantMessage  string
		wantEvidence string
	}{
		{name: "No DMARC TXT", wantStatus: model.Fail, wantMessage: "No DMARC"},
		{name: "NXDOMAIN", rcode: mdns.RcodeNameError, wantStatus: model.Fail, wantMessage: "No DMARC"},
		{name: "Unrelated TXT", records: []mdns.RR{dmarcTXT("verification=123")}, wantStatus: model.Fail, wantMessage: "No DMARC"},
		{name: "Non TXT RR ignored", records: []mdns.RR{&mdns.CNAME{Hdr: mdns.RR_Header{Name: "_dmarc.example.org.", Rrtype: mdns.TypeCNAME}}, dmarcTXT("v=DMARC1; p=reject")}, wantStatus: model.Pass, wantMessage: "p=reject"},
		{name: "Reject", records: []mdns.RR{dmarcTXT("v=DMARC1; p=reject")}, wantStatus: model.Pass, wantMessage: "p=reject", wantEvidence: "v=DMARC1"},
		{name: "Quarantine", records: []mdns.RR{dmarcTXT("v=DMARC1; p=quarantine; rua=mailto:a@example.org")}, wantStatus: model.Pass, wantMessage: "p=quarantine"},
		{name: "None", records: []mdns.RR{dmarcTXT("v=DMARC1; p=none")}, wantStatus: model.Warn, wantMessage: "p=none"},
		{name: "TXT split into strings", records: []mdns.RR{dmarcTXT("v=DMARC1; p=", "reject; rua=mailto:a@example.org")}, wantStatus: model.Pass, wantMessage: "p=reject", wantEvidence: "p=reject"},
		{name: "Spaces around tag", records: []mdns.RR{dmarcTXT("v=DMARC1;  p = quarantine  ")}, wantStatus: model.Pass, wantMessage: "p=quarantine"},
		{name: "No p tag", records: []mdns.RR{dmarcTXT("v=DMARC1; rua=mailto:a@example.org")}, wantStatus: model.Fail, wantMessage: "no valid p="},
		{name: "Only sp tag", records: []mdns.RR{dmarcTXT("v=DMARC1; sp=reject; pct=100")}, wantStatus: model.Fail, wantMessage: "no valid p="},
		{name: "Invalid p tag", records: []mdns.RR{dmarcTXT("v=DMARC1; p=maybe")}, wantStatus: model.Fail, wantMessage: "no valid p="},
		{name: "Empty p tag", records: []mdns.RR{dmarcTXT("v=DMARC1; p=")}, wantStatus: model.Fail, wantMessage: "no valid p="},
		{name: "P value cannot be partial", records: []mdns.RR{dmarcTXT("v=DMARC1; p=rejecting")}, wantStatus: model.Fail, wantMessage: "no valid p="},
		{name: "Version only", records: []mdns.RR{dmarcTXT("v=DMARC1")}, wantStatus: model.Fail, wantMessage: "no valid p="},
		{name: "Wrong version", records: []mdns.RR{dmarcTXT("v=DMARC2; p=reject")}, wantStatus: model.Fail, wantMessage: "No DMARC"},
		{name: "One unrelated and one DMARC", records: []mdns.RR{dmarcTXT("other=content"), dmarcTXT("v=DMARC1; p=reject")}, wantStatus: model.Pass, wantMessage: "p=reject"},
		{name: "Two DMARC records", records: []mdns.RR{dmarcTXT("v=DMARC1; p=none"), dmarcTXT("v=DMARC1; p=reject")}, wantStatus: model.Fail, wantMessage: "More than one", wantEvidence: " | "},
		{name: "Timeout", queryErr: context.DeadlineExceeded, wantStatus: model.Skip, wantMessage: "Could not retrieve"},
		{name: "Resolver SERVFAIL", queryErr: errors.New("SERVFAIL"), wantStatus: model.Skip, wantMessage: "SERVFAIL"},
		{name: "Nil response", nilResponse: true, wantStatus: model.Skip, wantMessage: "empty resolver response"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			queryCount := 0
			fake := dmarcQuerierFunc(func(_ context.Context, domain string, typ uint16, dnssec bool) (*mdns.Msg, error) {
				queryCount++
				if domain != "_dmarc.example.org" || typ != mdns.TypeTXT || dnssec {
					t.Fatalf("unexpected DNS query: domain=%q type=%d dnssec=%v", domain, typ, dnssec)
				}
				if tc.queryErr != nil {
					return nil, tc.queryErr
				}
				if tc.nilResponse {
					return nil, nil
				}
				return &mdns.Msg{Rcode: tc.rcode, Answer: tc.records}, nil
			})
			result := CheckDMARC(context.Background(), fake, "example.org", "1.1.1.1")
			if queryCount != 1 {
				t.Errorf("query count = %d, want 1", queryCount)
			}
			if result.RuleID != "DNS-02" || result.Status != tc.wantStatus {
				t.Errorf("result=%s/%s, want DNS-02/%s", result.RuleID, result.Status, tc.wantStatus)
			}
			if !strings.Contains(result.Message, tc.wantMessage) {
				t.Errorf("message=%q, expected part %q", result.Message, tc.wantMessage)
			}
			if !strings.Contains(result.Evidence, tc.wantEvidence) {
				t.Errorf("evidence=%q, expected part %q", result.Evidence, tc.wantEvidence)
			}
			if result.VerifyCommand != "dig @1.1.1.1 TXT _dmarc.example.org" {
				t.Errorf("verify command = %q", result.VerifyCommand)
			}
		})
	}
}

func TestCheckDMARCWithTrailingDot(t *testing.T) {
	fake := dmarcQuerierFunc(func(_ context.Context, name string, typ uint16, dnssec bool) (*mdns.Msg, error) {
		if name != "_dmarc.example.org" || typ != mdns.TypeTXT || dnssec {
			t.Fatalf("wrong query for trailing-dot domain: %q, type=%d, dnssec=%v", name, typ, dnssec)
		}
		return &mdns.Msg{Answer: []mdns.RR{dmarcTXT("v=DMARC1; p=quarantine")}}, nil
	})
	got := CheckDMARC(context.Background(), fake, "example.org.", "2001:4860:4860::8888")
	if got.Status != model.Pass || got.VerifyCommand != "dig @2001:4860:4860::8888 TXT _dmarc.example.org" {
		t.Fatalf("unexpected result for trailing-dot domain: %+v", got)
	}
}
