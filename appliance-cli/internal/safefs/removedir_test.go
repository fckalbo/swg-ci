package safefs

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func mustWrite(t *testing.T, p, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRemoveDirBeneathRemovesTheTreeAndNeverFollowsLinks(t *testing.T) {
	parent := t.TempDir()
	outside := t.TempDir()
	mustWrite(t, filepath.Join(outside, "keep.txt"), "keep")
	slot := filepath.Join(parent, "slot")
	mustWrite(t, filepath.Join(slot, "manifest.json"), "{}")
	mustWrite(t, filepath.Join(slot, "images", "a", "b", "img.tar"), "x")
	// Links inside the tree point out of it: they are unlinked, their targets stay.
	if err := os.Symlink(outside, filepath.Join(slot, "images", "out-dir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(outside, "keep.txt"), filepath.Join(slot, "out-file")); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(parent, "sibling", "x"), "x")

	if err := RemoveDirBeneath(parent, "slot"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(slot); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("slot still there: %v", err)
	}
	if b, err := os.ReadFile(filepath.Join(outside, "keep.txt")); err != nil || string(b) != "keep" {
		t.Fatalf("followed a link out of the tree: %q %v", b, err)
	}
	if _, err := os.Stat(filepath.Join(parent, "sibling", "x")); err != nil {
		t.Fatalf("sibling removed: %v", err)
	}
	// Missing: nothing to do.
	if err := RemoveDirBeneath(parent, "slot"); err != nil {
		t.Fatalf("missing slot: %v", err)
	}
	if err := RemoveDirBeneath(filepath.Join(parent, "nope"), "slot"); err != nil {
		t.Fatalf("missing parent: %v", err)
	}
}

func TestRemoveDirBeneathRefusesLinksAndBadNames(t *testing.T) {
	parent := t.TempDir()
	outside := t.TempDir()
	mustWrite(t, filepath.Join(outside, "keep.txt"), "keep")

	// The named entry is a symlink to a directory: refused, link and target stay.
	if err := os.Symlink(outside, filepath.Join(parent, "slot")); err != nil {
		t.Fatal(err)
	}
	if err := RemoveDirBeneath(parent, "slot"); !errors.Is(err, ErrNotDir) {
		t.Fatalf("symlinked slot: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(parent, "slot")); err != nil {
		t.Fatalf("link removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outside, "keep.txt")); err != nil {
		t.Fatalf("target touched: %v", err)
	}
	// A plain file is not a slot either.
	mustWrite(t, filepath.Join(parent, "file"), "x")
	if err := RemoveDirBeneath(parent, "file"); !errors.Is(err, ErrNotDir) {
		t.Fatalf("file: %v", err)
	}
	// A symlink in the parent path is refused (never resolved).
	real := filepath.Join(t.TempDir(), "real")
	mustWrite(t, filepath.Join(real, "slot", "x"), "x")
	linked := filepath.Join(t.TempDir(), "linked")
	if err := os.Symlink(real, linked); err != nil {
		t.Fatal(err)
	}
	if err := RemoveDirBeneath(linked, "slot"); err == nil {
		t.Fatal("removed through a symlinked parent")
	}
	if _, err := os.Stat(filepath.Join(real, "slot", "x")); err != nil {
		t.Fatalf("removed through a symlinked parent: %v", err)
	}
	for _, bad := range []string{"", ".", "..", "a/b", "../x", "a\x00b"} {
		if err := RemoveDirBeneath(parent, bad); err == nil {
			t.Fatalf("name %q accepted", bad)
		}
	}
	if err := RemoveDirBeneath("relative/dir", "x"); err == nil {
		t.Fatal("relative parent accepted")
	}
}
