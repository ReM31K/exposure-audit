package domain

import (
	"strings"
	"testing"
)

func TestNormalize(t *testing.T) {
	cases := []struct {
		input string
		want  string
		ok    bool
	}{
		{"example.org", "example.org", true},
		{"EXAMPLE.ORG.", "example.org", true},
		{"a-b.co.uk", "a-b.co.uk", true},
		{"xn--bcher-kva.example", "xn--bcher-kva.example", true},
		{"a.b", "a.b", true},
		{"single", "", false},
		{"example..org", "", false},
		{"example.org..", "", false},
		{"-example.org", "", false},
		{"example-.org", "", false},
		{"http://example.org", "", false},
		{"example.org:443", "", false},
		{"example.org/path", "", false},
		{"example.org ", "", false},
		{"bücher.example", "", false},
		{strings.Repeat("a", 64) + ".org", "", false},
		{strings.Repeat("a", 63) + ".org", strings.Repeat("a", 63) + ".org", true},
		{strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 62), "", false},
	}
	for _, tc := range cases {
		t.Run(tc.input, func(t *testing.T) {
			actual, valid := Normalize(tc.input)
			if valid != tc.ok || actual != tc.want {
				t.Fatalf("Normalize(%q)=(%q,%v), want (%q,%v)", tc.input, actual, valid, tc.want, tc.ok)
			}
		})
	}
}
