package domain

import "testing"

// A valid name contains only letters, digits and hyphens. A non-ASCII
// character must make the domain invalid even when strings.ToLower maps it
// to an ASCII letter: U+212A KELVIN SIGN lower-cases to "k".
func TestNormalizeRejectsNonASCIIFoldingToASCII(t *testing.T) {
	for _, input := range []string{"Kexample.com", "example.Kom"} {
		if got, valid := Normalize(input); valid || got != "" {
			t.Errorf("Normalize(%q)=(%q,%v), want (\"\",false)", input, got, valid)
		}
	}
}
