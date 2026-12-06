// Package dns provides DNS transport and address resolution for exposure-audit.
// DNS-01 through DNS-06 are implemented separately so they can be branch-tested
// without live Internet access.
package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	mdns "github.com/miekg/dns"

	"exposure-audit/internal/model"
)

// Querier is the narrow interface used by DNS-01..DNS-06.
// It allows deterministic unit tests with an in-memory DNS responder.
type Querier interface {
	Query(ctx context.Context, name string, recordType uint16, requestDNSSEC bool) (*mdns.Msg, error)
}

// exchangeFunc is injectable in this package's tests. Production uses miekg/dns.
type exchangeFunc func(ctx context.Context, network string, request *mdns.Msg, address string) (*mdns.Msg, error)

// Client sends every DNS request to the explicitly configured resolver.
// No system DNS resolver, dig, or other external command is used.
type Client struct {
	serverAddress string
	timeout       time.Duration
	exchange      exchangeFunc
}

// NewClient creates a client using the CLI's validated resolver and timeout.
// The resolver must be a bare IPv4 or IPv6 address; port 53 is mandatory.
func NewClient(cfg model.Config) (*Client, error) {
	ip, err := netip.ParseAddr(cfg.Resolver)
	if err != nil || ip.Zone() != "" {
		return nil, fmt.Errorf("invalid DNS resolver IP: %q", cfg.Resolver)
	}
	if cfg.TimeoutSeconds < 1 || cfg.TimeoutSeconds > 60 {
		return nil, fmt.Errorf("DNS timeout must be between 1 and 60 seconds")
	}

	return &Client{
		serverAddress: net.JoinHostPort(ip.String(), "53"),
		timeout:       time.Duration(cfg.TimeoutSeconds) * time.Second,
		exchange:      networkExchange,
	}, nil
}

func networkExchange(ctx context.Context, network string, request *mdns.Msg, address string) (*mdns.Msg, error) {
	client := &mdns.Client{Net: network}
	response, _, err := client.ExchangeContext(ctx, request, address)
	return response, err
}

// Query requests one DNS record type using UDP. It retries over TCP only when
// the UDP response has TC=1. Each transport operation gets its own timeout.
// NXDOMAIN and NOERROR/NODATA are legitimate responses; SERVFAIL, REFUSED and
// other DNS response errors are returned as errors so rule checks can SKIP.
// requestDNSSEC sets EDNS0 DO, allowing DNS-04 to inspect the response AD flag.
func (c *Client) Query(ctx context.Context, name string, recordType uint16, requestDNSSEC bool) (*mdns.Msg, error) {
	if _, ok := mdns.IsDomainName(name); !ok {
		return nil, fmt.Errorf("invalid DNS query name: %q", name)
	}

	question := new(mdns.Msg)
	question.SetQuestion(mdns.Fqdn(name), recordType)
	if requestDNSSEC {
		question.SetEdns0(1232, true)
	}

	response, err := c.exchangeOnce(ctx, "udp", question)
	if err != nil {
		return nil, fmt.Errorf("UDP DNS query %s: %w", name, err)
	}
	if response == nil {
		return nil, fmt.Errorf("UDP DNS query %s: empty response", name)
	}

	if response.Truncated {
		response, err = c.exchangeOnce(ctx, "tcp", question)
		if err != nil {
			return nil, fmt.Errorf("TCP retry for %s: %w", name, err)
		}
		if response == nil {
			return nil, fmt.Errorf("TCP retry for %s: empty response", name)
		}
		if response.Truncated {
			return nil, fmt.Errorf("TCP retry for %s: response is still truncated", name)
		}
	}

	switch response.Rcode {
	case mdns.RcodeSuccess, mdns.RcodeNameError:
		return response, nil
	default:
		return nil, fmt.Errorf("DNS query %s: resolver returned %s", name, mdns.RcodeToString[response.Rcode])
	}
}

func (c *Client) exchangeOnce(ctx context.Context, network string, request *mdns.Msg) (*mdns.Msg, error) {
	operationCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	return c.exchange(operationCtx, network, request, c.serverAddress)
}

// Resolve queries A and AAAA, in that order, and selects the first IPv4 address;
// only when no IPv4 address was returned does it select the first IPv6 address.
// A successful response without address records returns a Target with zero IP
// and nil error: the TLS/HTTP runner must handle an address-less target.
// If no usable address is available and a query failed, it returns an error.
func (c *Client) Resolve(ctx context.Context, domainName string) (model.Target, error) {
	target := model.Target{Domain: domainName}
	responseA, errA := c.Query(ctx, domainName, mdns.TypeA, false)
	responseAAAA, errAAAA := c.Query(ctx, domainName, mdns.TypeAAAA, false)

	if errA == nil {
		for _, answer := range responseA.Answer {
			a, ok := answer.(*mdns.A)
			if !ok {
				continue
			}
			v4 := a.A.To4()
			if v4 == nil {
				continue
			}
			var bytes [4]byte
			copy(bytes[:], v4)
			target.IP = netip.AddrFrom4(bytes)
			return target, nil
		}
	}

	if errAAAA == nil {
		for _, answer := range responseAAAA.Answer {
			aaaa, ok := answer.(*mdns.AAAA)
			if !ok {
				continue
			}
			v6 := aaaa.AAAA.To16()
			if v6 == nil || aaaa.AAAA.To4() != nil {
				continue
			}
			var bytes [16]byte
			copy(bytes[:], v6)
			target.IP = netip.AddrFrom16(bytes)
			return target, nil
		}
	}

	if errA != nil || errAAAA != nil {
		return target, errors.Join(errA, errAAAA)
	}
	return target, nil
}
