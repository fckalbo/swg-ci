package edition

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParse(t *testing.T) {
	cases := map[string]Edition{
		"lite\n":      Lite,
		"community\n": Community,
		"lite":        Lite,
		"community":   Community,
	}
	for in, want := range cases {
		if got, ok := Parse([]byte(in)); !ok || got != want {
			t.Errorf("%q: got %q ok=%v", in, got, ok)
		}
	}
	for _, bad := range []string{"", "\n", "Lite\n", " lite\n", "lite\nextra\n", "business\n", "community-standard\n", "lite\n\n"} {
		if got, ok := Parse([]byte(bad)); ok {
			t.Errorf("%q accepted as %q", bad, got)
		}
	}
}

func TestReadFileMissingIsNotAnEdition(t *testing.T) {
	if _, ok := ReadFile(filepath.Join(t.TempDir(), "edition")); ok {
		t.Fatal("missing file must not give an edition")
	}
	p := filepath.Join(t.TempDir(), "edition")
	_ = os.WriteFile(p, []byte("community\n"), 0o644)
	if ed, ok := ReadFile(p); !ok || ed != Community {
		t.Fatalf("got %q %v", ed, ok)
	}
}

func TestFilePathIgnoresOverrideWithoutTestMarker(t *testing.T) {
	t.Setenv("AMASTAN_EDITION_FILE", "/tmp/evil-edition")
	if FilePath() != "/etc/amastan/edition" {
		t.Fatalf("FilePath=%q", FilePath())
	}
}
