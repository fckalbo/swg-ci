package stackenv

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// W3-K r7 P4: between Lstat (regular file) and open, a kept secrets/ entry can be replaced
// with a symlink. The copy must refuse to follow it (bash twin: O_RDONLY|O_NOFOLLOW).
func TestCopyServiceSecretsEntryRefusesSymlinkReplacedAfterLstat(t *testing.T) {
	dir := t.TempDir()
	src := filepath.Join(dir, "README.md")
	dst := filepath.Join(dir, "README.md.out")
	if err := os.WriteFile(src, []byte("kept-notes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("secret-victim\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	copyServiceSecretsEntryAfterLstat = func(path string) {
		if err := os.Remove(path); err != nil {
			t.Errorf("remove before plant: %v", err)
			return
		}
		if err := os.Symlink(victim, path); err != nil {
			t.Errorf("plant symlink: %v", err)
		}
	}
	t.Cleanup(func() { copyServiceSecretsEntryAfterLstat = nil })

	err := copyServiceSecretsEntry(src, dst)
	if err == nil {
		t.Fatal("copy must refuse a symlink planted after Lstat")
	}
	if !errors.Is(err, syscall.ELOOP) && !strings.Contains(strings.ToLower(err.Error()), "loop") {
		// Linux: ELOOP; accept any error that is not a successful follow of the link.
		t.Logf("refusal error: %v", err)
	}
	if _, err := os.Lstat(dst); err == nil {
		t.Fatal("destination must not be created when the source open is refused")
	}
	if b, err := os.ReadFile(victim); err != nil || string(b) != "secret-victim\n" {
		t.Fatalf("link target must be untouched (err %v)", err)
	}
}
