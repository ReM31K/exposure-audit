package dns

import (
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	"exposure-audit/internal/model"
)

func config() model.Config {
	return model.Config{Resolver: "1.1.1.1", TimeoutSeconds: 5}
}

func makeResponse(request *mdns.Msg, rcode int, records ...mdns.RR) *mdns.Msg {
	result := new(mdns.Msg)
	result.SetReply(request)
	result.Rcode = rcode
	result.Answer = records
	return result
}

func TestNewClientValidatesConfiguration(t *testing.T) {
	cases := []struct {
		name     string
		resolver string
		timeout  int
		wantErr  bool
		wantAddr string
	}{
		{"IPv4", "1.1.1.1", 5, false, "1.1.1.1:53"},
		{"IPv6", "2001:4860:4860::8888", 60, false, "[2001:4860:4860::8888]:53"},
		{"hostname", "dns.google", 5, true, ""},
		{"IP with port", "1.1.1.1:53", 5, true, ""},
		{"scoped IPv6", "fe80::1%12", 5, true, ""},
		{"zero timeout", "1.1.1.1", 0, true, ""},
		{"too long timeout", "1.1.1.1", 61, true, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client, err := NewClient(model.Config{Resolver: tc.resolver, TimeoutSeconds: tc.timeout})
			if (err != nil) != tc.wantErr {
				t.Fatalf("NewClient() error = %v, wantErr %v", err, tc.wantErr)
			}
			if !tc.wantErr && client.serverAddress != tc.wantAddr {
				t.Fatalf("server address = %q, want %q", client.serverAddress, tc.wantAddr)
			}
		})
	}
}

func TestQueryUsesSelectedServerAndUDP(t *testing.T) {
	c, _ := NewClient(config())
	calls := 0
	c.exchange = func(ctx context.Context, network string, question *mdns.Msg, address string) (*mdns.Msg, error) {
		calls++
		if network != "udp" || address != "1.1.1.1:53" {
			t.Fatalf("got transport %s and resolver %s", network, address)
		}
		if len(question.Question) != 1 || question.Question[0].Name != "example.org." || question.Question[0].Qtype != mdns.TypeA {
			t.Fatalf("unexpected question: %+v", question.Question)
		}
		if _, ok := ctx.Deadline(); !ok {
			t.Fatal("per-operation deadline not set")
		}
		return makeResponse(question, mdns.RcodeSuccess, &mdns.A{
			Hdr: mdns.RR_Header{Name: "example.org.", Rrtype: mdns.TypeA, Class: mdns.ClassINET},
			A:   net.ParseIP("192.0.2.10").To4(),
		}), nil
	}
	got, err := c.Query(context.Background(), "example.org", mdns.TypeA, false)
	if err != nil || got == nil || calls != 1 || len(got.Answer) != 1 {
		t.Fatalf("Query response=%v, error=%v, calls=%d", got, err, calls)
	}
}

func TestQueryRetriesTruncatedResponseViaTCP(t *testing.T) {
	c, _ := NewClient(config())
	var networks []string
	c.exchange = func(_ context.Context, network string, q *mdns.Msg, _ string) (*mdns.Msg, error) {
		networks = append(networks, network)
		if network == "udp" {
			answer := makeResponse(q, mdns.RcodeSuccess)
			answer.Truncated = true
			return answer, nil
		}
		return makeResponse(q, mdns.RcodeSuccess), nil
	}
	_, err := c.Query(context.Background(), "example.org", mdns.TypeTXT, false)
	if err != nil || strings.Join(networks, ",") != "udp,tcp" {
		t.Fatalf("unexpected error=%v networks=%v", err, networks)
	}
}

func TestQueryRequestsDNSSECWhenAsked(t *testing.T) {
	c, _ := NewClient(config())
	c.exchange = func(_ context.Context, network string, q *mdns.Msg, _ string) (*mdns.Msg, error) {
		if q.IsEdns0() == nil || !q.IsEdns0().Do() || q.Question[0].Qtype != mdns.TypeA {
			t.Fatal("DNSSEC query must request EDNS0 DO for the A record")
		}
		response := makeResponse(q, mdns.RcodeSuccess)
		response.AuthenticatedData = true
		return response, nil
	}
	resp, err := c.Query(context.Background(), "example.org", mdns.TypeA, true)
	if err != nil || !resp.AuthenticatedData {
		t.Fatalf("DNSSEC answer=%v, error=%v", resp, err)
	}
}

func TestQueryAcceptsNXDOMAINAndNODATA(t *testing.T) {
	for _, rcode := range []int{mdns.RcodeNameError, mdns.RcodeSuccess} {
		t.Run(mdns.RcodeToString[rcode], func(t *testing.T) {
			c, _ := NewClient(config())
			c.exchange = func(_ context.Context, _ string, q *mdns.Msg, _ string) (*mdns.Msg, error) {
				return makeResponse(q, rcode), nil
			}
			got, err := c.Query(context.Background(), "missing.example.org", mdns.TypeA, false)
			if err != nil || got.Rcode != rcode {
				t.Fatalf("NXDOMAIN/NODATA should not be a transport failure: answer=%v err=%v", got, err)
			}
		})
	}
}

func TestQueryReturnsErrorsForResolverFailures(t *testing.T) {
	cases := []struct {
		name      string
		responses func(_ context.Context, network string, q *mdns.Msg, _ string) (*mdns.Msg, error)
	}{
		{"SERVFAIL", func(_ context.Context, _ string, q *mdns.Msg, _ string) (*mdns.Msg, error) {
			return makeResponse(q, mdns.RcodeServerFailure), nil
		}},
		{"REFUSED", func(_ context.Context, _ string, q *mdns.Msg, _ string) (*mdns.Msg, error) {
			return makeResponse(q, mdns.RcodeRefused), nil
		}},
		{"UDP error", func(_ context.Context, _ string, _ *mdns.Msg, _ string) (*mdns.Msg, error) {
			return nil, errors.New("network unavailable")
		}},
		{"UDP empty response", func(_ context.Context, _ string, _ *mdns.Msg, _ string) (*mdns.Msg, error) {
			return nil, nil
		}},
		{"TCP error", func(_ context.Context, network string, q *mdns.Msg, _ string) (*mdns.Msg, error) {
			if network == "tcp" {
				return nil, errors.New("connection refused")
			}
			response := makeResponse(q, mdns.RcodeSuccess)
			response.Truncated = true
			return response, nil
		}},
		{"TCP empty response", func(_ context.Context, network string, q *mdns.Msg, _ string) (*mdns.Msg, error) {
			if network == "tcp" {
				return nil, nil
			}
			response := makeResponse(q, mdns.RcodeSuccess)
			response.Truncated = true
			return response, nil
		}},
		{"TCP still truncated", func(_ context.Context, _ string, q *mdns.Msg, _ string) (*mdns.Msg, error) {
			response := makeResponse(q, mdns.RcodeSuccess)
			response.Truncated = true
			return response, nil
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, _ := NewClient(config())
			c.exchange = tc.responses
			got, err := c.Query(context.Background(), "example.org", mdns.TypeA, false)
			if err == nil || got != nil {
				t.Fatalf("wanted error, got result=%v err=%v", got, err)
			}
		})
	}
}

func TestQueryTimeoutAndCancellation(t *testing.T) {
	c, _ := NewClient(config())
	c.exchange = func(ctx context.Context, _ string, _ *mdns.Msg, _ string) (*mdns.Msg, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := c.Query(ctx, "example.org", mdns.TypeA, false)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation, got %v", err)
	}
}

func TestQueryRejectsInvalidName(t *testing.T) {
	c, _ := NewClient(config())
	c.exchange = func(_ context.Context, _ string, _ *mdns.Msg, _ string) (*mdns.Msg, error) {
		t.Fatal("should not query network for invalid name")
		return nil, nil
	}
	if _, err := c.Query(context.Background(), "invalid..example", mdns.TypeA, false); err == nil {
		t.Fatal("expected invalid name error")
	}
}

func TestResolveSelectsIPv4EvenIfIPv6Exists(t *testing.T) {
	c, _ := NewClient(config())
	var types []uint16
	c.exchange = func(_ context.Context, _ string, q *mdns.Msg, _ string) (*mdns.Msg, error) {
		typ := q.Question[0].Qtype
		types = append(types, typ)
		if typ == mdns.TypeA {
			return makeResponse(q, mdns.RcodeSuccess,
				&mdns.CNAME{Hdr: mdns.RR_Header{Name: "example.org.", Rrtype: mdns.TypeCNAME}},
				&mdns.A{Hdr: mdns.RR_Header{Name: "example.org.", Rrtype: mdns.TypeA}, A: net.ParseIP("192.0.2.1").To4()},
				&mdns.A{Hdr: mdns.RR_Header{Name: "example.org.", Rrtype: mdns.TypeA}, A: net.ParseIP("192.0.2.2").To4()},
			), nil
		}
		return makeResponse(q, mdns.RcodeSuccess,
			&mdns.AAAA{Hdr: mdns.RR_Header{Name: "example.org.", Rrtype: mdns.TypeAAAA}, AAAA: net.ParseIP("2001:db8::1")}), nil
	}
	target, err := c.Resolve(context.Background(), "example.org")
	if err != nil || target.IP.String() != "192.0.2.1" || target.Domain != "example.org" {
		t.Fatalf("resolved %+v with error %v", target, err)
	}
	if len(types) != 2 || types[0] != mdns.TypeA || types[1] != mdns.TypeAAAA {
		t.Fatalf("A and AAAA must both be queried: %v", types)
	}
}

func TestResolveFallsBackToIPv6(t *testing.T) {
	c, _ := NewClient(config())
	c.exchange = func(_ context.Context, _ string, q *mdns.Msg, _ string) (*mdns.Msg, error) {
		if q.Question[0].Qtype == mdns.TypeA {
			return makeResponse(q, mdns.RcodeSuccess), nil
		}
		return makeResponse(q, mdns.RcodeSuccess,
			&mdns.AAAA{Hdr: mdns.RR_Header{Name: "example.org.", Rrtype: mdns.TypeAAAA}, AAAA: net.ParseIP("2001:db8::42")}), nil
	}
	target, err := c.Resolve(context.Background(), "example.org")
	if err != nil || target.IP.String() != "2001:db8::42" {
		t.Fatalf("resolved %+v with error %v", target, err)
	}
}

func TestResolveNoAddressesIsNotResolverError(t *testing.T) {
	c, _ := NewClient(config())
	c.exchange = func(_ context.Context, _ string, q *mdns.Msg, _ string) (*mdns.Msg, error) {
		return makeResponse(q, mdns.RcodeNameError), nil
	}
	target, err := c.Resolve(context.Background(), "missing.example.org")
	if err != nil || target.IP.IsValid() {
		t.Fatalf("expected zero IP with no error; target=%v err=%v", target, err)
	}
}

func TestResolveKeepsGoodIPv4OnAAAAError(t *testing.T) {
	c, _ := NewClient(config())
	c.exchange = func(_ context.Context, _ string, q *mdns.Msg, _ string) (*mdns.Msg, error) {
		if q.Question[0].Qtype == mdns.TypeA {
			return makeResponse(q, mdns.RcodeSuccess,
				&mdns.A{Hdr: mdns.RR_Header{Name: "example.org.", Rrtype: mdns.TypeA}, A: net.ParseIP("192.0.2.7").To4()}), nil
		}
		return nil, errors.New("AAAA query failed")
	}
	target, err := c.Resolve(context.Background(), "example.org")
	if err != nil || target.IP.String() != "192.0.2.7" {
		t.Fatalf("should keep valid IPv4; target=%v err=%v", target, err)
	}
}

func TestResolveReturnsErrorWhenNothingUsableAndSomeQueryFails(t *testing.T) {
	c, _ := NewClient(config())
	c.exchange = func(_ context.Context, _ string, q *mdns.Msg, _ string) (*mdns.Msg, error) {
		if q.Question[0].Qtype == mdns.TypeA {
			return makeResponse(q, mdns.RcodeSuccess), nil
		}
		return nil, errors.New("server failure")
	}
	target, err := c.Resolve(context.Background(), "example.org")
	if err == nil || target.IP.IsValid() {
		t.Fatalf("expected error and zero IP; target=%v err=%v", target, err)
	}
}

func TestResolveUsesWorkingIPv6WhenAQueryFails(t *testing.T) {
	c, _ := NewClient(config())
	c.exchange = func(_ context.Context, _ string, q *mdns.Msg, _ string) (*mdns.Msg, error) {
		if q.Question[0].Qtype == mdns.TypeA {
			return nil, errors.New("A timeout")
		}
		return makeResponse(q, mdns.RcodeSuccess,
			&mdns.AAAA{Hdr: mdns.RR_Header{Name: "example.org.", Rrtype: mdns.TypeAAAA}, AAAA: net.ParseIP("2001:db8::55")}), nil
	}
	target, err := c.Resolve(context.Background(), "example.org")
	if err != nil || target.IP.String() != "2001:db8::55" {
		t.Fatalf("should keep available IPv6; target=%v err=%v", target, err)
	}
}

func TestOperationTimeoutIsConfigured(t *testing.T) {
	cfg := config()
	cfg.TimeoutSeconds = 3
	c, _ := NewClient(cfg)
	if c.timeout != 3*time.Second {
		t.Fatalf("timeout=%v", c.timeout)
	}
}
