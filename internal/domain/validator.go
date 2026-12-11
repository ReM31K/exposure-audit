// Package domain validates and normalizes domain names without accessing the network.
package domain

import (
	"strings"
	"unicode/utf8"
)

// Normalize returns the lower-case domain without its optional trailing dot.
// Domain existence is not checked: invalid syntax is the only rejection criterion.
func Normalize(input string) (string, bool) {
	// Only ASCII is allowed. Checked before lower-casing because
	// strings.ToLower maps some non-ASCII letters (U+212A KELVIN SIGN) to ASCII.
	for i := 0; i < len(input); i++ {
		if input[i] >= utf8.RuneSelf {
			return "", false
		}
	}
	name := strings.ToLower(input)
	name = strings.TrimSuffix(name, ".") // only one trailing dot is permitted

	if len(name) == 0 || len(name) > 253 {
		return "", false
	}

	labels := strings.Split(name, ".")
	if len(labels) < 2 {
		return "", false
	}
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '-' {
				return "", false
			}
		}
	}
	return name, true
}
