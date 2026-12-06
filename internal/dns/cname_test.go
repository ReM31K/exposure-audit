package dns

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"

	mdns "github.com/miekg/dns"

	"exposure-audit/internal/model"
)

type cnameReply struct {
	answer *mdns.Msg
	err    error
}

type cnameFake struct {
	t       *testing.T
	replies map[string]cnameReply
	calls   []string
}

func (f *cnameFake) Query(_ context.Context, owner string, rrType uint16, dnssec bool) (*mdns.Msg, error) {
	if rrType != mdns.TypeCNAME || dnssec {
		f.t.Fatalf("unexpected DNS query: %q, type %d, DO=%v", owner, rrType, dnssec)
	}
	f.calls = append(f.calls, owner)
	r, ok := f.replies[owner]
	if !ok {
		f.t.Fatalf("no fake response for %q", owner)
	}
	return r.answer, r.err
}

func cnameRecord(owner, target string) mdns.RR {
	return &mdns.CNAME{
		Hdr:    mdns.RR_Header{Name: mdns.Fqdn(owner), Rrtype: mdns.TypeCNAME, Class: mdns.ClassINET},
		Target: mdns.Fqdn(target),
	}
}

func cnameMsg(rcode int, records ...mdns.RR) cnameReply {
	return cnameReply{answer: &mdns.Msg{Rcode: rcode, Answer: records}}
}

func TestCheckCNAME(t *testing.T) {
	const start = "www.example.org"
	const resolver = "1.1.1.1"
	cases := []struct {
		name     string
		input    string
		replies  map[string]cnameReply
		status   model.Status
		message  string
		evidence string
		calls    []string
	}{
		{
			name: "no CNAME is PASS", input: start,
			replies: map[string]cnameReply{start: cnameMsg(mdns.RcodeSuccess)},
			status:  model.Pass, message: "No CNAME", evidence: start,
			calls: []string{start},
		},
		{
			name: "NXDOMAIN on initial name without CNAME is PASS", input: start,
			replies: map[string]cnameReply{start: cnameMsg(mdns.RcodeNameError)},
			status:  model.Pass, message: "No CNAME", evidence: start,
			calls: []string{start},
		},
		{
			name: "ignore irrelevant record and unrelated CNAME", input: start,
			replies: map[string]cnameReply{start: cnameMsg(mdns.RcodeSuccess,
				&mdns.TXT{Hdr: mdns.RR_Header{Name: mdns.Fqdn(start), Rrtype: mdns.TypeTXT}, Txt: []string{"test"}},
				cnameRecord("other.example.org", "else.example.net"),
			)},
			status: model.Pass, message: "No CNAME", evidence: start,
			calls: []string{start},
		},
		{
			name: "one hop to non-CNAME is PASS", input: start,
			replies: map[string]cnameReply{
				start:             cnameMsg(mdns.RcodeSuccess, cnameRecord(start, "end.example.net")),
				"end.example.net": cnameMsg(mdns.RcodeSuccess, &mdns.A{Hdr: mdns.RR_Header{Name: "end.example.net.", Rrtype: mdns.TypeA}}),
			},
			status: model.Pass, message: "after 1 hop", evidence: start + " -> end.example.net",
			calls: []string{start, "end.example.net"},
		},
		{
			name: "chain normalizes case and trailing dots", input: "WWW.Example.ORG.",
			replies: map[string]cnameReply{
				start:           cnameMsg(mdns.RcodeSuccess, cnameRecord("WWW.EXAMPLE.ORG", "A.Example.NET.")),
				"a.example.net": cnameMsg(mdns.RcodeSuccess, cnameRecord("a.example.net", "B.Example.NET")),
				"b.example.net": cnameMsg(mdns.RcodeSuccess),
			},
			status: model.Pass, message: "after 2 hop", evidence: start + " -> a.example.net -> b.example.net",
			calls: []string{start, "a.example.net", "b.example.net"},
		},
		{
			name: "NXDOMAIN after CNAME is FAIL", input: start,
			replies: map[string]cnameReply{
				start:                cnameMsg(mdns.RcodeSuccess, cnameRecord(start, "absent.example.net")),
				"absent.example.net": cnameMsg(mdns.RcodeNameError),
			},
			status: model.Fail, message: "dangling", evidence: start + " -> absent.example.net",
			calls: []string{start, "absent.example.net"},
		},
		{
			name: "NXDOMAIN with CNAME in initial answer is FAIL", input: start,
			replies: map[string]cnameReply{
				start: cnameMsg(mdns.RcodeNameError, cnameRecord(start, "absent.example.net")),
			},
			status: model.Fail, message: "dangling", evidence: start + " -> absent.example.net",
			calls: []string{start},
		},
		{
			name: "two-node CNAME cycle is FAIL", input: start,
			replies: map[string]cnameReply{
				start:           cnameMsg(mdns.RcodeSuccess, cnameRecord(start, "b.example.org")),
				"b.example.org": cnameMsg(mdns.RcodeSuccess, cnameRecord("B.EXAMPLE.ORG", "WWW.EXAMPLE.ORG")),
			},
			status: model.Fail, message: "loop", evidence: start + " -> b.example.org -> " + start,
			calls: []string{start, "b.example.org"},
		},
		{
			name: "self CNAME cycle is FAIL", input: start,
			replies: map[string]cnameReply{
				start: cnameMsg(mdns.RcodeSuccess, cnameRecord(start, "WWW.EXAMPLE.ORG")),
			},
			status: model.Fail, message: "loop", evidence: start + " -> " + start,
			calls: []string{start},
		},
		{
			name: "SERVFAIL from fake is SKIP", input: start,
			replies: map[string]cnameReply{start: cnameMsg(mdns.RcodeServerFailure)},
			status:  model.Skip, message: "response code", evidence: start,
			calls: []string{start},
		},
		{
			name: "resolver timeout is SKIP", input: start,
			replies: map[string]cnameReply{start: {err: context.DeadlineExceeded}},
			status:  model.Skip, message: "deadline exceeded", evidence: start,
			calls: []string{start},
		},
		{
			name: "nil DNS response is SKIP", input: start,
			replies: map[string]cnameReply{start: {}},
			status:  model.Skip, message: "empty resolver response", evidence: start,
			calls: []string{start},
		},
		{
			name: "error after one hop is SKIP", input: start,
			replies: map[string]cnameReply{
				start:             cnameMsg(mdns.RcodeSuccess, cnameRecord(start, "end.example.net")),
				"end.example.net": {err: errors.New("connection refused")},
			},
			status: model.Skip, message: "connection refused", evidence: start + " -> end.example.net",
			calls: []string{start, "end.example.net"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fake := &cnameFake{t: t, replies: tc.replies}
			out := CheckCNAME(context.Background(), fake, tc.input, resolver)
			if out.RuleID != "DNS-06" || out.Status != tc.status {
				t.Errorf("got %s/%s; want DNS-06/%s", out.RuleID, out.Status, tc.status)
			}
			if !strings.Contains(out.Message, tc.message) {
				t.Errorf("message %q does not contain %q", out.Message, tc.message)
			}
			if out.Evidence != tc.evidence {
				t.Errorf("evidence %q; want %q", out.Evidence, tc.evidence)
			}
			if out.VerifyCommand != "dig @"+resolver+" CNAME "+canonicalCNAME(tc.input) {
				t.Errorf("verify %q", out.VerifyCommand)
			}
			if !reflect.DeepEqual(fake.calls, tc.calls) {
				t.Errorf("queries %v; want %v", fake.calls, tc.calls)
			}
		})
	}
}

func TestCheckCNAMEHopLimit(t *testing.T) {
	for _, hops := range []int{8, 9} {
		t.Run(fmt.Sprintf("%d hops", hops), func(t *testing.T) {
			const start = "www.example.org"
			replies := make(map[string]cnameReply)
			calls := make([]string, 0, hops+1)
			current := start
			for i := 1; i <= hops; i++ {
				next := fmt.Sprintf("node%d.example.org", i)
				replies[current] = cnameMsg(mdns.RcodeSuccess, cnameRecord(current, next))
				calls = append(calls, current)
				current = next
			}
			if hops == 8 {
				replies[current] = cnameMsg(mdns.RcodeSuccess)
				calls = append(calls, current)
			}

			fake := &cnameFake{t: t, replies: replies}
			got := CheckCNAME(context.Background(), fake, start, "9.9.9.9")
			if hops == 8 {
				if got.Status != model.Pass || !strings.Contains(got.Message, "after 8 hop") {
					t.Fatalf("eight hops should pass: %+v", got)
				}
			} else if got.Status != model.Fail || !strings.Contains(got.Message, "exceeds 8") {
				t.Fatalf("nine hops should fail: %+v", got)
			}
			if !reflect.DeepEqual(fake.calls, calls) {
				t.Errorf("queried %v; want %v", fake.calls, calls)
			}
			if got.VerifyCommand != "dig @9.9.9.9 CNAME "+start {
				t.Errorf("unexpected verify: %s", got.VerifyCommand)
			}
		})
	}
}
