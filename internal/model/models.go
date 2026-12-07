// Package model contains data contracts shared by the DNS, TLS, HTTP and output packages.
package model

import (
	"crypto/x509"
	"net/netip"
)

// CheckGroup selects a whole rule group; individual rules cannot be disabled.
type CheckGroup string

const (
	ChecksAll  CheckGroup = "ALL"
	ChecksDNS  CheckGroup = "DNS"
	ChecksTLS  CheckGroup = "TLS"
	ChecksHTTP CheckGroup = "HTTP"
)

// SeverityFilter controls visibility only: results still count toward summaries and exit codes.
type SeverityFilter string

const (
	SeverityAll  SeverityFilter = "" // display PASS, WARN, FAIL and SKIP
	SeverityWarn SeverityFilter = "WARN"
	SeverityFail SeverityFilter = "FAIL"
)

// Config is parsed and validated before the first network request.
type Config struct {
	Verbose        bool
	Checks         CheckGroup
	Severity       SeverityFilter
	TimeoutSeconds int
	Resolver       string
	InputFile      string
	Domains        []string // lower-case, normalized, deduplicated; file domains first
}

// Status is the outcome of an individual security rule.
type Status string

const (
	Pass Status = "PASS"
	Warn Status = "WARN"
	Fail Status = "FAIL"
	Skip Status = "SKIP"
)

// RuleResult is returned by every check. Only the output package prints it.
type RuleResult struct {
	RuleID        string
	Status        Status
	Message       string
	Evidence      string
	VerifyCommand string
}

// Target is the selected domain and its one selected IPv4/IPv6 address.
// A zero IP (not IsValid()) means address resolution failed or returned no usable address.
type Target struct {
	Domain string
	IP     netip.Addr
}

// TLSState distinguishes a failed handshake from a completed handshake with
// an untrusted, expired, or hostname-invalid certificate. The latter must not
// prevent HTTP inspection under the supplied specification.
type TLSState struct {
	HandshakeCompleted bool
	CertificateTrusted bool
	PeerCertificates   []*x509.Certificate // received in the successful handshake
	FailureReason      string
	// TimedOut reports that the handshake failed because a network operation
	// exceeded the configured timeout (TLS-01 SKIP instead of FAIL).
	TimedOut bool
}
