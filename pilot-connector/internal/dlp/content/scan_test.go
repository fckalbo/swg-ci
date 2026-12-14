package content

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHashFileStream(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.txt")
	if err := os.WriteFile(p, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	h, n, err := HashFileStream(p)
	if err != nil {
		t.Fatal(err)
	}
	if n != 5 || len(h) != 64 {
		t.Fatalf("hash=%s n=%d", h, n)
	}
}

func TestScanFileTextPCI(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "card.txt")
	// Valid Visa-like test pattern (not a real card).
	if err := os.WriteFile(p, []byte("card 4111111111111111 end"), 0o644); err != nil {
		t.Fatal(err)
	}
	hits := ScanFileText(p, 4096)
	if len(hits) == 0 {
		t.Fatal("expected pci hit")
	}
	sig, label := PrimaryHit(hits)
	if sig == "" || label == "" {
		t.Fatalf("primary empty %#v", hits)
	}
}

func TestPathHeuristic(t *testing.T) {
	hits := pathHeuristic(`/Users/x/finance/report.xlsx`)
	if len(hits) == 0 {
		t.Fatal("expected path hit")
	}
}
