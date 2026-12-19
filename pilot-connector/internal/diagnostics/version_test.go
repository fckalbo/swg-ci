package diagnostics

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Default Version base must match pilot-connector/VERSION so an unstamped lab binary
// cannot drift below the packaged release line (review P4).
func TestDefaultVersionBaseMatchesVERSIONFile(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "VERSION"))
	if err != nil {
		t.Fatal(err)
	}
	fileVer := strings.TrimSpace(string(raw))
	base, _, _ := strings.Cut(Version, "-")
	if base != fileVer {
		t.Fatalf("diagnostics.Version=%q base=%q; pilot-connector/VERSION=%q", Version, base, fileVer)
	}
	if !strings.HasSuffix(Version, "-lab") {
		t.Fatalf("default Version must be the lab label (…-lab), got %q", Version)
	}
}
