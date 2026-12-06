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

type dnssecQuery struct {
	name   string
	typ    uint16
	dnssec bool
}

type dnssecAnswer struct {
	msg *mdns.Msg
	err error
}

type dnssecFake struct {
	t       *testing.T
	replies map[dnssecQuery]dnssecAnswer
	calls   []dnssecQuery
}

func (f *dnssecFake) Query(_ context.Context, name string, typ uint16, dnssec bool) (*mdns.Msg, error) {
	call := dnssecQuery{name, typ, dnssec}
	f.calls = append(f.calls, call)
	reply, exists := f.replies[call]
	if !exists {
		f.t.Fatalf("unexpected query: %+v", call)
	}
	return reply.msg, reply.err
}

func dsRecord(name string) mdns.RR {
	return &mdns.DS{Hdr: mdns.RR_Header{Name: mdns.Fqdn(name), Rrtype: mdns.TypeDS, Class: mdns.ClassINET}, KeyTag: 12345, Algorithm: 8, DigestType: 2, Digest: "AABBCC"}
}
func soaRecord(name string) mdns.RR {
	return &mdns.SOA{Hdr: mdns.RR_Header{Name: mdns.Fqdn(name), Rrtype: mdns.TypeSOA, Class: mdns.ClassINET}, Ns: "ns1.example.org.", Mbox: "admin.example.org."}
}
func fakeReply(rcode int, answers ...mdns.RR) dnssecAnswer {
	return dnssecAnswer{msg: &mdns.Msg{Rcode: rcode, Answer: answers}}
}

func TestCheckDNSSEC(t *testing.T) {
	const zone = "example.org"
	const name = "www.example.org"
	cases := []struct {
		title     string
		domain    string
		resolver  string
		responses map[dnssecQuery]dnssecAnswer
		expected  []dnssecQuery
		status    model.Status
		message   string
		evidence  []string
	}{
		{
			title:  "zone apex DS and validated answer PASS",
			domain: zone, resolver: "1.1.1.1",
			responses: map[dnssecQuery]dnssecAnswer{
				{zone, mdns.TypeSOA, false}: fakeReply(mdns.RcodeSuccess, soaRecord(zone)),
				{zone, mdns.TypeDS, false}:  fakeReply(mdns.RcodeSuccess, dsRecord(zone)),
				{zone, mdns.TypeA, true}:    {msg: &mdns.Msg{AuthenticatedData: true}},
			},
			expected: []dnssecQuery{{zone, mdns.TypeSOA, false}, {zone, mdns.TypeDS, false}, {zone, mdns.TypeA, true}},
			status:   model.Pass, message: "DNSSEC enabled", evidence: []string{"zone=example.org", "DS records=1", "AD=true"},
		},
		{
			title:  "SOA in authority section reveals parent zone",
			domain: name, resolver: "2001:4860:4860::8888",
			responses: map[dnssecQuery]dnssecAnswer{
				{name, mdns.TypeSOA, false}: {msg: &mdns.Msg{Ns: []mdns.RR{soaRecord(zone)}}},
				{zone, mdns.TypeDS, false}:  fakeReply(mdns.RcodeSuccess, dsRecord(zone)),
				{name, mdns.TypeA, true}:    {msg: &mdns.Msg{AuthenticatedData: true}},
			},
			expected: []dnssecQuery{{name, mdns.TypeSOA, false}, {zone, mdns.TypeDS, false}, {name, mdns.TypeA, true}},
			status:   model.Pass, message: "DNSSEC enabled", evidence: []string{"DS records=1", "AD=true"},
		},
		{
			title:  "ascend SOA labels after NOERROR NODATA and NXDOMAIN",
			domain: "deep.www.example.org",
			responses: map[dnssecQuery]dnssecAnswer{
				{"deep.www.example.org", mdns.TypeSOA, false}: fakeReply(mdns.RcodeNameError),
				{name, mdns.TypeSOA, false}:                   fakeReply(mdns.RcodeSuccess, &mdns.TXT{Hdr: mdns.RR_Header{Rrtype: mdns.TypeTXT}}),
				{zone, mdns.TypeSOA, false}:                   fakeReply(mdns.RcodeSuccess, soaRecord(zone)),
				{zone, mdns.TypeDS, false}:                    fakeReply(mdns.RcodeSuccess, dsRecord(zone)),
				{"deep.www.example.org", mdns.TypeA, true}:    {msg: &mdns.Msg{AuthenticatedData: true}},
			},
			expected: []dnssecQuery{{"deep.www.example.org", mdns.TypeSOA, false}, {name, mdns.TypeSOA, false}, {zone, mdns.TypeSOA, false}, {zone, mdns.TypeDS, false}, {"deep.www.example.org", mdns.TypeA, true}},
			status:   model.Pass, message: "DNSSEC enabled", evidence: []string{"zone=example.org"},
		},
		{
			title:  "no DS even if AD is set WARN",
			domain: zone,
			responses: map[dnssecQuery]dnssecAnswer{
				{zone, mdns.TypeSOA, false}: fakeReply(mdns.RcodeSuccess, soaRecord(zone)),
				{zone, mdns.TypeDS, false}:  fakeReply(mdns.RcodeSuccess),
				{zone, mdns.TypeA, true}:    {msg: &mdns.Msg{AuthenticatedData: true}},
			},
			expected: []dnssecQuery{{zone, mdns.TypeSOA, false}, {zone, mdns.TypeDS, false}, {zone, mdns.TypeA, true}},
			status:   model.Warn, message: "not fully confirmed", evidence: []string{"DS records=0", "AD=true"},
		},
		{
			title:  "DS present AD false WARN",
			domain: zone,
			responses: map[dnssecQuery]dnssecAnswer{
				{zone, mdns.TypeSOA, false}: fakeReply(mdns.RcodeSuccess, dsRecord(zone), soaRecord(zone)),
				{zone, mdns.TypeDS, false}:  fakeReply(mdns.RcodeSuccess, dsRecord(zone), dsRecord(zone)),
				{zone, mdns.TypeA, true}:    {msg: &mdns.Msg{AuthenticatedData: false}},
			},
			expected: []dnssecQuery{{zone, mdns.TypeSOA, false}, {zone, mdns.TypeDS, false}, {zone, mdns.TypeA, true}},
			status:   model.Warn, message: "not fully confirmed", evidence: []string{"DS records=2", "AD=false"},
		},
		{
			title:  "DS for another name does not count",
			domain: zone,
			responses: map[dnssecQuery]dnssecAnswer{
				{zone, mdns.TypeSOA, false}: fakeReply(mdns.RcodeSuccess, soaRecord(zone)),
				{zone, mdns.TypeDS, false}:  fakeReply(mdns.RcodeSuccess, dsRecord("other.example.org"), &mdns.TXT{Hdr: mdns.RR_Header{Rrtype: mdns.TypeTXT}}),
				{zone, mdns.TypeA, true}:    {msg: &mdns.Msg{AuthenticatedData: false}},
			},
			expected: []dnssecQuery{{zone, mdns.TypeSOA, false}, {zone, mdns.TypeDS, false}, {zone, mdns.TypeA, true}},
			status:   model.Warn, message: "not fully confirmed", evidence: []string{"DS records=0"},
		},
		{
			title:  "DS owner comparisons ignore case and trailing dot",
			domain: "Example.ORG.",
			responses: map[dnssecQuery]dnssecAnswer{
				{zone, mdns.TypeSOA, false}: fakeReply(mdns.RcodeSuccess, &mdns.SOA{Hdr: mdns.RR_Header{Name: "EXAMPLE.ORG.", Rrtype: mdns.TypeSOA}}),
				{zone, mdns.TypeDS, false}:  fakeReply(mdns.RcodeSuccess, dsRecord("EXAMPLE.ORG")),
				{zone, mdns.TypeA, true}:    {msg: &mdns.Msg{AuthenticatedData: true}},
			},
			expected: []dnssecQuery{{zone, mdns.TypeSOA, false}, {zone, mdns.TypeDS, false}, {zone, mdns.TypeA, true}},
			status:   model.Pass, message: "DNSSEC enabled", evidence: []string{"zone=example.org", "DS records=1"},
		},
		{
			title:  "SOA with unrelated owner ignored",
			domain: zone,
			responses: map[dnssecQuery]dnssecAnswer{
				{zone, mdns.TypeSOA, false}: fakeReply(mdns.RcodeSuccess, soaRecord("unrelated.net")),
			},
			expected: []dnssecQuery{{zone, mdns.TypeSOA, false}},
			status:   model.Skip, message: "no SOA record found",
		},
		{
			title:  "SOA with empty owner ignored",
			domain: zone,
			responses: map[dnssecQuery]dnssecAnswer{
				{zone, mdns.TypeSOA, false}: fakeReply(mdns.RcodeSuccess, &mdns.SOA{Hdr: mdns.RR_Header{Name: "."}}),
			},
			expected: []dnssecQuery{{zone, mdns.TypeSOA, false}},
			status:   model.Skip, message: "no SOA record found",
		},
		{
			title:     "SOA failure returns SKIP",
			domain:    zone,
			responses: map[dnssecQuery]dnssecAnswer{{zone, mdns.TypeSOA, false}: {err: context.DeadlineExceeded}},
			expected:  []dnssecQuery{{zone, mdns.TypeSOA, false}},
			status:    model.Skip, message: "deadline exceeded",
		},
		{
			title:     "SOA empty response returns SKIP",
			domain:    zone,
			responses: map[dnssecQuery]dnssecAnswer{{zone, mdns.TypeSOA, false}: {}},
			expected:  []dnssecQuery{{zone, mdns.TypeSOA, false}},
			status:    model.Skip, message: "empty resolver response",
		},
		{
			title:  "DS query error returns SKIP",
			domain: zone,
			responses: map[dnssecQuery]dnssecAnswer{
				{zone, mdns.TypeSOA, false}: fakeReply(mdns.RcodeSuccess, soaRecord(zone)),
				{zone, mdns.TypeDS, false}:  {err: errors.New("SERVFAIL")},
			},
			expected: []dnssecQuery{{zone, mdns.TypeSOA, false}, {zone, mdns.TypeDS, false}},
			status:   model.Skip, message: "SERVFAIL",
		},
		{
			title:  "DS empty reply returns SKIP",
			domain: zone,
			responses: map[dnssecQuery]dnssecAnswer{
				{zone, mdns.TypeSOA, false}: fakeReply(mdns.RcodeSuccess, soaRecord(zone)),
				{zone, mdns.TypeDS, false}:  {},
			},
			expected: []dnssecQuery{{zone, mdns.TypeSOA, false}, {zone, mdns.TypeDS, false}},
			status:   model.Skip, message: "empty resolver response",
		},
		{
			title:  "A query timeout returns SKIP",
			domain: zone,
			responses: map[dnssecQuery]dnssecAnswer{
				{zone, mdns.TypeSOA, false}: fakeReply(mdns.RcodeSuccess, soaRecord(zone)),
				{zone, mdns.TypeDS, false}:  fakeReply(mdns.RcodeSuccess, dsRecord(zone)),
				{zone, mdns.TypeA, true}:    {err: context.DeadlineExceeded},
			},
			expected: []dnssecQuery{{zone, mdns.TypeSOA, false}, {zone, mdns.TypeDS, false}, {zone, mdns.TypeA, true}},
			status:   model.Skip, message: "deadline exceeded",
		},
		{
			title:  "A response nil returns SKIP",
			domain: zone,
			responses: map[dnssecQuery]dnssecAnswer{
				{zone, mdns.TypeSOA, false}: fakeReply(mdns.RcodeSuccess, soaRecord(zone)),
				{zone, mdns.TypeDS, false}:  fakeReply(mdns.RcodeSuccess, dsRecord(zone)),
				{zone, mdns.TypeA, true}:    {},
			},
			expected: []dnssecQuery{{zone, mdns.TypeSOA, false}, {zone, mdns.TypeDS, false}, {zone, mdns.TypeA, true}},
			status:   model.Skip, message: "empty resolver response",
		},
		{
			title:  "NODATA and unvalidated A WARN",
			domain: zone,
			responses: map[dnssecQuery]dnssecAnswer{
				{zone, mdns.TypeSOA, false}: fakeReply(mdns.RcodeSuccess, soaRecord(zone)),
				{zone, mdns.TypeDS, false}:  fakeReply(mdns.RcodeNameError),
				{zone, mdns.TypeA, true}:    {msg: &mdns.Msg{Rcode: mdns.RcodeNameError, AuthenticatedData: false}},
			},
			expected: []dnssecQuery{{zone, mdns.TypeSOA, false}, {zone, mdns.TypeDS, false}, {zone, mdns.TypeA, true}},
			status:   model.Warn, message: "not fully confirmed", evidence: []string{"DS records=0", "AD=false"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.title, func(t *testing.T) {
			fake := &dnssecFake{t: t, replies: tc.responses}
			output := CheckDNSSEC(context.Background(), fake, tc.domain, tc.resolver)
			if output.RuleID != "DNS-04" || output.Status != tc.status {
				t.Errorf("result=%s/%s; want DNS-04/%s", output.RuleID, output.Status, tc.status)
			}
			if !strings.Contains(output.Message, tc.message) {
				t.Errorf("message=%q; expected %q", output.Message, tc.message)
			}
			for _, fragment := range tc.evidence {
				if !strings.Contains(output.Evidence, fragment) {
					t.Errorf("evidence=%q; expected fragment %q", output.Evidence, fragment)
				}
			}
			if got, want := output.VerifyCommand, "dig @"+tc.resolver+" +dnssec A "+strings.ToLower(strings.TrimSuffix(tc.domain, ".")); got != want {
				t.Errorf("verify=%q; want %q", got, want)
			}
			if !reflect.DeepEqual(fake.calls, tc.expected) {
				t.Errorf("queries=%+v; want %+v", fake.calls, tc.expected)
			}
		})
	}
}
