package cli

import (
	"errors"
	"strings"
	"testing"
)

// failingReader simulates a disk/file I/O error after a file was opened.
type failingReader struct{}

func (failingReader) Read(_ []byte) (int, error) {
	return 0, errors.New("simulated I/O failure")
}

func TestReadDomainLinesIOError(t *testing.T) {
	_, err := readDomainLines(failingReader{})
	if err == nil || err.Error() != "Input file could not be read" {
		t.Fatalf("expected file-read error, got %v", err)
	}
}

func TestReadDomainLinesEOF(t *testing.T) {
	names, err := readDomainLines(strings.NewReader("EXAMPLE.ORG"))
	if err != nil {
		t.Fatal(err)
	}
	if len(names) != 1 || names[0] != "example.org" {
		t.Fatalf("unexpected domains: %#v", names)
	}
}
