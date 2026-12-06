package domain

import (
	"strings"
	"testing"
)

func TestDomainBoundaryAndSyntaxClasses(t *testing.T) {
	label63 := strings.Repeat("a", 63)
	label61 := strings.Repeat("b", 61)
	exactly253 := strings.Join([]string{label63, label63, label63, label61}, ".")
	if len(exactly253) != 253 {
		t.Fatal("incorrect test fixture")
	}

	for _, test := range []struct {
		name, input, want string
		valid             bool
	}{
		{"253 valid", exactly253, exactly253, true},
		{"254 invalid", exactly253 + "x", "", false},
		{"trailing dot valid", "EXAMPLE.COM.", "example.com", true},
		{"two trailing dots invalid", "example.com..", "", false},
		{"only one label invalid", "example", "", false},
		{"label too long invalid", strings.Repeat("a", 64) + ".com", "", false},
		{"starts hyphen invalid", "-a.example", "", false},
		{"ends hyphen invalid", "a-.example", "", false},
		{"empty label invalid", "a..b", "", false},
		{"no scheme", "https://example.com", "", false},
		{"no port", "example.com:443", "", false},
		{"no underscore", "abc_def.example", "", false},
		{"no unicode", "bücher.example", "", false},
		{"no whitespace", " example.com ", "", false},
		{"fully empty", "", "", false},
		{"just a dot", ".", "", false},
		{"hyphen inside valid", "my-domain.example", "my-domain.example", true},
		{"punycode valid", "xn--bcher-kva.example", "xn--bcher-kva.example", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, valid := Normalize(test.input)
			if got != test.want || valid != test.valid {
				t.Fatalf("Normalize(%q)=(%q,%v), want (%q,%v)", test.input, got, valid, test.want, test.valid)
			}
		})
	}
}
