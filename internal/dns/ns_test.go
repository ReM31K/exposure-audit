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

type nsQuery struct {
	owner  string
	rrType uint16
	dnssec bool
}

type nsReply struct {
	response *mdns.Msg
	err      error
}

type nsQuerier struct {
	t       *testing.T
	replies map[nsQuery]nsReply
	calls   []nsQuery
}

func (q *nsQuerier) Query(_ context.Context, owner string, rrType uint16, dnssec bool) (*mdns.Msg, error) {
	query := nsQuery{owner, rrType, dnssec}
	q.calls = append(q.calls, query)
	answer, ok := q.replies[query]
	if !ok {
		q.t.Fatalf("unexpected DNS query: %+v", query)
	}
	return answer.response, answer.err
}

func nsSOA(owner string) mdns.RR {
	return &mdns.SOA{Hdr: mdns.RR_Header{Name: mdns.Fqdn(owner), Rrtype: mdns.TypeSOA, Class: mdns.ClassINET}}
}

func nsRR(owner, nameServer string) mdns.RR {
	return &mdns.NS{Hdr: mdns.RR_Header{Name: mdns.Fqdn(owner), Rrtype: mdns.TypeNS, Class: mdns.ClassINET}, Ns: nameServer}
}

func nsMessage(records ...mdns.RR) nsReply {
	return nsReply{response: &mdns.Msg{Answer: records}}
}

func TestCheckNS(t *testing.T) {
	const zone = "example.org"
	cases := []struct {
		name          string
		domain        string
		resolver      string
		replies       map[nsQuery]nsReply
		expected      []nsQuery
		status        model.Status
		messagePart   string
		evidenceParts []string
		verifyOwner   string
	}{
		{
			name:     "two distinct name servers pass",
			domain:   zone,
			resolver: "1.1.1.1",
			replies: map[nsQuery]nsReply{
				{zone, mdns.TypeSOA, false}: nsMessage(nsSOA(zone)),
				{zone, mdns.TypeNS, false}:  nsMessage(nsRR(zone, "ns2.example.org."), nsRR(zone, "ns1.example.org.")),
			},
			expected: []nsQuery{{zone, mdns.TypeSOA, false}, {zone, mdns.TypeNS, false}},
			status:   model.Pass, messagePart: "at least two",
			evidenceParts: []string{"zone=example.org", "distinct NS=2", "ns1.example.org, ns2.example.org"},
			verifyOwner:   zone,
		},
		{
			name:     "child domain uses SOA authority section to find zone",
			domain:   "www.example.org",
			resolver: "2001:4860:4860::8888",
			replies: map[nsQuery]nsReply{
				{"www.example.org", mdns.TypeSOA, false}: {response: &mdns.Msg{Ns: []mdns.RR{nsSOA(zone)}}},
				{zone, mdns.TypeNS, false}:               nsMessage(nsRR(zone, "ns1.example.org."), nsRR(zone, "ns2.example.org.")),
			},
			expected: []nsQuery{{"www.example.org", mdns.TypeSOA, false}, {zone, mdns.TypeNS, false}},
			status:   model.Pass, messagePart: "at least two",
			evidenceParts: []string{"zone=example.org", "distinct NS=2"},
			verifyOwner:   zone,
		},
		{
			name:   "one NS warns",
			domain: zone,
			replies: map[nsQuery]nsReply{
				{zone, mdns.TypeSOA, false}: nsMessage(nsSOA(zone)),
				{zone, mdns.TypeNS, false}:  nsMessage(nsRR(zone, "ns1.example.org.")),
			},
			expected: []nsQuery{{zone, mdns.TypeSOA, false}, {zone, mdns.TypeNS, false}},
			status:   model.Warn, messagePart: "fewer than two",
			evidenceParts: []string{"distinct NS=1", "ns1.example.org"}, verifyOwner: zone,
		},
		{
			name:   "no NS warns",
			domain: zone,
			replies: map[nsQuery]nsReply{
				{zone, mdns.TypeSOA, false}: nsMessage(nsSOA(zone)),
				{zone, mdns.TypeNS, false}:  nsMessage(),
			},
			expected: []nsQuery{{zone, mdns.TypeSOA, false}, {zone, mdns.TypeNS, false}},
			status:   model.Warn, messagePart: "fewer than two",
			evidenceParts: []string{"distinct NS=0"}, verifyOwner: zone,
		},
		{
			name:   "case and trailing dot do not make a distinct server",
			domain: "ExAmPlE.ORG.",
			replies: map[nsQuery]nsReply{
				{zone, mdns.TypeSOA, false}: nsMessage(nsSOA("EXAMPLE.ORG")),
				{zone, mdns.TypeNS, false}: nsMessage(
					nsRR("EXAMPLE.ORG", "NS1.EXAMPLE.ORG."),
					nsRR(zone, "ns1.example.org"),
					nsRR(zone, "Ns1.Example.Org."),
				),
			},
			expected: []nsQuery{{zone, mdns.TypeSOA, false}, {zone, mdns.TypeNS, false}},
			status:   model.Warn, messagePart: "fewer than two",
			evidenceParts: []string{"distinct NS=1"}, verifyOwner: zone,
		},
		{
			name:   "ignore other record types other zone owners and empty NS names",
			domain: zone,
			replies: map[nsQuery]nsReply{
				{zone, mdns.TypeSOA, false}: nsMessage(nsSOA(zone)),
				{zone, mdns.TypeNS, false}: nsMessage(
					&mdns.TXT{Hdr: mdns.RR_Header{Name: mdns.Fqdn(zone), Rrtype: mdns.TypeTXT}},
					nsRR("other.org", "ns.other.org."),
					nsRR(zone, ""),
					nsRR(zone, "ns1.example.org."),
				),
			},
			expected: []nsQuery{{zone, mdns.TypeSOA, false}, {zone, mdns.TypeNS, false}},
			status:   model.Warn, messagePart: "fewer than two",
			evidenceParts: []string{"distinct NS=1", "ns1.example.org"}, verifyOwner: zone,
		},
		{
			name:   "ascend parent names to discover SOA",
			domain: "deep.www.example.org",
			replies: map[nsQuery]nsReply{
				{"deep.www.example.org", mdns.TypeSOA, false}: nsMessage(),
				{"www.example.org", mdns.TypeSOA, false}:      nsMessage(),
				{zone, mdns.TypeSOA, false}:                   nsMessage(nsSOA(zone)),
				{zone, mdns.TypeNS, false}:                    nsMessage(nsRR(zone, "a.example.org"), nsRR(zone, "b.example.org")),
			},
			expected: []nsQuery{{"deep.www.example.org", mdns.TypeSOA, false}, {"www.example.org", mdns.TypeSOA, false}, {zone, mdns.TypeSOA, false}, {zone, mdns.TypeNS, false}},
			status:   model.Pass, messagePart: "at least two", evidenceParts: []string{"distinct NS=2"}, verifyOwner: zone,
		},
		{
			name:     "no SOA located skips",
			domain:   zone,
			replies:  map[nsQuery]nsReply{{zone, mdns.TypeSOA, false}: nsMessage()},
			expected: []nsQuery{{zone, mdns.TypeSOA, false}},
			status:   model.Skip, messagePart: "no SOA record found", verifyOwner: zone,
		},
		{
			name:     "SOA DNS failure skips",
			domain:   zone,
			replies:  map[nsQuery]nsReply{{zone, mdns.TypeSOA, false}: {err: context.DeadlineExceeded}},
			expected: []nsQuery{{zone, mdns.TypeSOA, false}},
			status:   model.Skip, messagePart: "deadline exceeded", verifyOwner: zone,
		},
		{
			name:     "SOA empty response skips",
			domain:   zone,
			replies:  map[nsQuery]nsReply{{zone, mdns.TypeSOA, false}: {}},
			expected: []nsQuery{{zone, mdns.TypeSOA, false}},
			status:   model.Skip, messagePart: "empty resolver response", verifyOwner: zone,
		},
		{
			name:   "NS DNS failure skips",
			domain: zone,
			replies: map[nsQuery]nsReply{
				{zone, mdns.TypeSOA, false}: nsMessage(nsSOA(zone)),
				{zone, mdns.TypeNS, false}:  {err: errors.New("SERVFAIL")},
			},
			expected: []nsQuery{{zone, mdns.TypeSOA, false}, {zone, mdns.TypeNS, false}},
			status:   model.Skip, messagePart: "SERVFAIL", verifyOwner: zone,
		},
		{
			name:   "NS empty response skips",
			domain: zone,
			replies: map[nsQuery]nsReply{
				{zone, mdns.TypeSOA, false}: nsMessage(nsSOA(zone)),
				{zone, mdns.TypeNS, false}:  {},
			},
			expected: []nsQuery{{zone, mdns.TypeSOA, false}, {zone, mdns.TypeNS, false}},
			status:   model.Skip, messagePart: "empty resolver response", verifyOwner: zone,
		},
		{
			name:   "NXDOMAIN with no NS warns after valid zone SOA",
			domain: zone,
			replies: map[nsQuery]nsReply{
				{zone, mdns.TypeSOA, false}: nsMessage(nsSOA(zone)),
				{zone, mdns.TypeNS, false}:  {response: &mdns.Msg{Rcode: mdns.RcodeNameError}},
			},
			expected: []nsQuery{{zone, mdns.TypeSOA, false}, {zone, mdns.TypeNS, false}},
			status:   model.Warn, messagePart: "fewer than two", evidenceParts: []string{"distinct NS=0"}, verifyOwner: zone,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &nsQuerier{t: t, replies: tc.replies}
			out := CheckNS(context.Background(), fake, tc.domain, tc.resolver)
			if out.RuleID != "DNS-05" || out.Status != tc.status {
				t.Errorf("got %s/%s; want DNS-05/%s", out.RuleID, out.Status, tc.status)
			}
			if !strings.Contains(out.Message, tc.messagePart) {
				t.Errorf("message %q does not contain %q", out.Message, tc.messagePart)
			}
			for _, part := range tc.evidenceParts {
				if !strings.Contains(out.Evidence, part) {
					t.Errorf("evidence %q does not contain %q", out.Evidence, part)
				}
			}
			if !reflect.DeepEqual(fake.calls, tc.expected) {
				t.Errorf("calls %+v; want %+v", fake.calls, tc.expected)
			}
			if out.VerifyCommand != "dig @"+tc.resolver+" NS "+tc.verifyOwner {
				t.Errorf("verify %q; want %q", out.VerifyCommand, "dig @"+tc.resolver+" NS "+tc.verifyOwner)
			}
		})
	}
}
