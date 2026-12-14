package software

import (
	"os"
	"path/filepath"
	"testing"
)

func TestClassifyBrowserAllowlist(t *testing.T) {
	if classifyBrowser("Google Chrome", "Google Chrome") != "chrome" {
		t.Fatal("chrome")
	}
	if classifyBrowser("Mozilla Firefox 128 ESR", "Mozilla Firefox 128 ESR") != "firefox" {
		t.Fatal("firefox")
	}
	if classifyBrowser("Opera Stable", "Opera Stable") != "" {
		t.Fatal("opera must be dropped")
	}
}

func TestVerifySHA256(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pkg.msi")
	if err := os.WriteFile(path, []byte("msi-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum, err := fileSHA256(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifySHA256(path, sum); err != nil {
		t.Fatal(err)
	}
	if err := verifySHA256(path, "deadbeef"); err == nil {
		t.Fatal("expected mismatch")
	}
}
