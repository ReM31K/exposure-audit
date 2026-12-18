package http

// Certification of the faults seeded in the HTTP rules for the black-box
// exercise. The specification of the exercise requires that the faults
//
//   - cause visible failures: in the scenario of its trigger, each fault
//     makes its rule print a result different from the correct one; and
//   - do not overlap: in that scenario every other rule still prints its
//     correct result, although all the faults are present in the code, so
//     each fault can be seen without fixing the others.
//
// Every scenario starts from a well-configured site (all seven rules PASS)
// and changes only what triggers one fault. Local servers are used, so the
// certification is repeatable and needs no Internet access.

import (
	"context"
	nethttp "net/http"
	"strings"
	"testing"

	"exposure-audit/internal/model"
)

// site describes how the local HTTP and HTTPS servers answer.
type site struct {
	redirectStatus   int    // status of the answer on port 80
	redirectLocation string // its Location header
	headers          map[string]string
	securityTxt      string
}

// wellConfigured is a site on which every rule passes and no fault triggers.
func wellConfigured() site {
	return site{
		redirectStatus:   nethttp.StatusMovedPermanently,
		redirectLocation: "https://" + testDomain + "/",
		headers: map[string]string{
			"Strict-Transport-Security": "max-age=31536000; includeSubDomains",
			"Content-Security-Policy":   "default-src 'self'; frame-ancestors 'none'",
			"X-Content-Type-Options":    "nosniff",
			"X-Frame-Options":           "DENY",
			"Referrer-Policy":           "no-referrer",
			"Server":                    "nginx",
		},
		securityTxt: "Contact: mailto:security@example.test\n",
	}
}

func auditSite(t *testing.T, s site, cfg model.Config) []model.RuleResult {
	t.Helper()
	httpSrv := newServer(t, false, func(w nethttp.ResponseWriter, _ *nethttp.Request) {
		w.Header().Set("Location", s.redirectLocation)
		w.WriteHeader(s.redirectStatus)
	})
	httpsSrv := newServer(t, true, func(w nethttp.ResponseWriter, r *nethttp.Request) {
		if r.URL.Path == securityTxtPath {
			w.Write([]byte(s.securityTxt))
			return
		}
		for name, value := range s.headers {
			if value != "" {
				w.Header().Set(name, value)
			}
		}
	})
	return newTestAuditor(t, httpSrv, httpsSrv).Audit(context.Background(), testTarget(), cfg, handshakeOK)
}

// ruleIndex maps "HTTP-0N" to its position in the results.
func ruleIndex(id string) int { return int(id[len(id)-1] - '1') }

// assertOnlyRuleChanged checks that the rule `id` has status `faulty`
// (different from PASS, the correct result) and message containing `msg`,
// and that every other rule is still PASS.
func assertOnlyRuleChanged(t *testing.T, results []model.RuleResult, id string, faulty model.Status, msg string) {
	t.Helper()
	if got := ruleIDs(results); got != allIDs {
		t.Fatalf("rule order %q", got)
	}
	for i, r := range results {
		if i == ruleIndex(id) {
			if r.Status != faulty || !strings.Contains(r.Message, msg) {
				t.Errorf("%s (seeded fault): got %s %q, want %s containing %q", r.RuleID, r.Status, r.Message, faulty, msg)
			}
			continue
		}
		if r.Status != model.Pass {
			t.Errorf("%s must be unaffected: got %s %q, want PASS", r.RuleID, r.Status, r.Message)
		}
	}
}

func TestSeededFaultsDoNotTriggerOnAWellConfiguredSite(t *testing.T) {
	for _, cfg := range []model.Config{testConfig(), {TimeoutSeconds: 42}, {TimeoutSeconds: 42, Verbose: true}} {
		for _, r := range auditSite(t, wellConfigured(), cfg) {
			if r.Status != model.Pass {
				t.Errorf("cfg %+v: %s got %s %q, want PASS", cfg, r.RuleID, r.Status, r.Message)
			}
		}
	}
}

// Each fault is visible in its own scenario and changes only its rule.
// The comment of each case gives the correct result.
func TestSeededFaultsAreVisibleAndDoNotOverlap(t *testing.T) {
	verbose42 := model.Config{TimeoutSeconds: 42, Verbose: true}
	tests := []struct {
		name   string
		change func(*site)
		cfg    model.Config
		rule   string
		faulty model.Status
		msg    string
	}{
		{ // F1, correct: PASS
			name:   "F1 HTTP-01 redirect with status 308",
			change: func(s *site) { s.redirectStatus = nethttp.StatusPermanentRedirect },
			cfg:    testConfig(), rule: "HTTP-01", faulty: model.Fail, msg: "No redirect to HTTPS (HTTP 308",
		},
		{ // F2, correct: PASS (frame-ancestors is framing protection)
			name:   "F2 HTTP-04 frame-ancestors without X-Frame-Options",
			change: func(s *site) { s.headers["X-Frame-Options"] = "" },
			cfg:    testConfig(), rule: "HTTP-04", faulty: model.Warn, msg: "Missing framing protection",
		},
		{ // F3, correct: WARN (the version is revealed)
			name:   "F3 HTTP-06 version after the server name",
			change: func(s *site) { s.headers["Server"] = "nginx/1.31.8" },
			cfg:    testConfig(), rule: "HTTP-06", faulty: model.Pass, msg: "reveals no version: nginx/1.31.8",
		},
		{ // F4, correct: PASS
			name:   "F4 HTTP-07 Contact not on the first line",
			change: func(s *site) { s.securityTxt = "# Our security policy\nContact: mailto:security@example.test\n" },
			cfg:    testConfig(), rule: "HTTP-07", faulty: model.Warn, msg: "has no Contact: line",
		},
		{ // F5, correct: PASS (the header is present)
			name: "F5 HTTP-05 list of referrer policies",
			change: func(s *site) {
				s.headers["Referrer-Policy"] = "origin-when-cross-origin, strict-origin-when-cross-origin"
			},
			cfg: testConfig(), rule: "HTTP-05", faulty: model.Warn, msg: "invalid value",
		},
		{ // F6, correct: PASS
			name: "F6 HTTP-01 https redirect with explicit port 443",
			change: func(s *site) {
				s.redirectStatus, s.redirectLocation = nethttp.StatusFound, "https://"+testDomain+":443/"
			},
			cfg: testConfig(), rule: "HTTP-01", faulty: model.Fail, msg: "No redirect to HTTPS (HTTP 302 to https://example.test:443/)",
		},
		{ // F7 (easter egg), correct: PASS
			name:   "F7 HTTP-01 -verbose -timeout 42 and redirect to another host",
			change: func(s *site) { s.redirectLocation = "https://www." + testDomain + "/" },
			cfg:    verbose42, rule: "HTTP-01", faulty: model.Fail, msg: "No redirect to HTTPS (HTTP 301 to https://www.example.test/)",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := wellConfigured()
			tt.change(&s)
			assertOnlyRuleChanged(t, auditSite(t, s, tt.cfg), tt.rule, tt.faulty, tt.msg)
		})
	}
}

// The easter egg needs all three pieces: without any one of them the
// redirect to another host is correctly PASS.
func TestEasterEggNeedsTheWholeCombination(t *testing.T) {
	toOtherHost := wellConfigured()
	toOtherHost.redirectLocation = "https://www." + testDomain + "/"
	sameHost := wellConfigured()

	cases := []struct {
		name string
		s    site
		cfg  model.Config
	}{
		{"without -verbose", toOtherHost, model.Config{TimeoutSeconds: 42}},
		{"with -timeout 41", toOtherHost, model.Config{TimeoutSeconds: 41, Verbose: true}},
		{"redirect to the same host", sameHost, model.Config{TimeoutSeconds: 42, Verbose: true}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if r := auditSite(t, c.s, c.cfg)[0]; r.Status != model.Pass {
				t.Fatalf("HTTP-01: got %s %q, want PASS", r.Status, r.Message)
			}
		})
	}
}

// The faults in different rules can be seen at the same time on one site:
// none of them hides another.
func TestSeededFaultsInDifferentRulesAreVisibleTogether(t *testing.T) {
	s := wellConfigured()
	s.redirectStatus = nethttp.StatusPermanentRedirect                                         // F1
	s.headers["X-Frame-Options"] = ""                                                          // F2
	s.headers["Server"] = "nginx/1.31.8"                                                       // F3
	s.securityTxt = "# Our security policy\nContact: mailto:security@example.test\n"           // F4
	s.headers["Referrer-Policy"] = "origin-when-cross-origin, strict-origin-when-cross-origin" // F5

	want := map[string]model.Status{
		"HTTP-01": model.Fail, "HTTP-02": model.Pass, "HTTP-03": model.Pass, "HTTP-04": model.Warn,
		"HTTP-05": model.Warn, "HTTP-06": model.Pass, "HTTP-07": model.Warn,
	}
	for _, r := range auditSite(t, s, testConfig()) {
		if r.Status != want[r.RuleID] {
			t.Errorf("%s: got %s %q, want %s", r.RuleID, r.Status, r.Message, want[r.RuleID])
		}
	}
}
