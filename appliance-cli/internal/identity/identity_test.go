package identity

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestEnsureCreatesOnceAndKeeps(t *testing.T) {
	p := filepath.Join(t.TempDir(), "identity", "appliance_id")
	if _, err := Read(p); !errors.Is(err, ErrNotSet) {
		t.Fatalf("read before ensure: %v", err)
	}
	id, err := Ensure(p)
	if err != nil {
		t.Fatal(err)
	}
	if !Valid(id) {
		t.Fatalf("id %q", id)
	}
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o644 {
		t.Fatalf("mode %o", st.Mode().Perm())
	}
	again, err := Ensure(p)
	if err != nil || again != id {
		t.Fatalf("second ensure %q %v, want %q", again, err, id)
	}
}

func TestReadRejectsMalformed(t *testing.T) {
	p := filepath.Join(t.TempDir(), "appliance_id")
	if err := os.WriteFile(p, []byte("dep-XYZ\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(p); err == nil || errors.Is(err, ErrNotSet) {
		t.Fatalf("err=%v", err)
	}
	// Ensure must not overwrite a file it cannot parse (it may be a real id from elsewhere).
	if _, err := Ensure(p); err == nil {
		t.Fatal("ensure replaced a malformed id")
	}
}

func TestValid(t *testing.T) {
	for _, s := range []string{"dep-0123456789abcdef"} {
		if !Valid(s) {
			t.Errorf("%q should be valid", s)
		}
	}
	for _, s := range []string{"", "dep-local", "dep-0123456789ABCDEF", "0123456789abcdef", "dep-0123456789abcdef\n"} {
		if Valid(s) {
			t.Errorf("%q should be invalid", s)
		}
	}
}
