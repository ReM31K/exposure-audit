package dns

import (
    "context"
    "net"
    "testing"

    mdns "github.com/miekg/dns"
)

// A resolver may return unrelated records along with A/AAAA answers.
// These synthetic responses also exercise the defensive checks for malformed
// address data, without requiring public DNS or a running DNS server.
func TestResolveSkipsInvalidAddressRecords(t *testing.T) {
    c, err := NewClient(config())
    if err != nil {
        t.Fatalf("NewClient: %v", err)
    }

    c.exchange = func(_ context.Context, network string, q *mdns.Msg, _ string) (*mdns.Msg, error) {
        if network != "udp" {
            t.Fatalf("unexpected transport: %s", network)
        }
        switch q.Question[0].Qtype {
        case mdns.TypeA:
            // Valid A resource-record type, but invalid IPv4 payload.
            // net.IP.To4() must be nil, so it must be ignored.
            return makeResponse(q, mdns.RcodeSuccess,
                &mdns.A{
                    Hdr: mdns.RR_Header{Name: "example.org.", Rrtype: mdns.TypeA, Class: mdns.ClassINET},
                    A:   net.ParseIP("2001:db8::1"),
                }), nil
        case mdns.TypeAAAA:
            return makeResponse(q, mdns.RcodeSuccess,
                // A CNAME is a valid response record, but not an AAAA record.
                &mdns.CNAME{Hdr: mdns.RR_Header{Name: "example.org.", Rrtype: mdns.TypeCNAME, Class: mdns.ClassINET}},
                // Missing address bytes: To16() == nil.
                &mdns.AAAA{Hdr: mdns.RR_Header{Name: "example.org.", Rrtype: mdns.TypeAAAA, Class: mdns.ClassINET}},
                // An IPv4-mapped address must not be used as an IPv6 fallback.
                &mdns.AAAA{
                    Hdr:  mdns.RR_Header{Name: "example.org.", Rrtype: mdns.TypeAAAA, Class: mdns.ClassINET},
                    AAAA: net.ParseIP("::ffff:192.0.2.9"),
                },
                // The first usable address is this genuine IPv6 address.
                &mdns.AAAA{
                    Hdr:  mdns.RR_Header{Name: "example.org.", Rrtype: mdns.TypeAAAA, Class: mdns.ClassINET},
                    AAAA: net.ParseIP("2001:db8::42"),
                },
            ), nil
        default:
            t.Fatalf("unexpected DNS query type: %d", q.Question[0].Qtype)
            return nil, nil
        }
    }

    target, err := c.Resolve(context.Background(), "example.org")
    if err != nil {
        t.Fatalf("Resolve failed: %v", err)
    }
    if got, want := target.IP.String(), "2001:db8::42"; got != want {
        t.Fatalf("selected IP = %s; want %s", got, want)
    }
}
