package breakglass

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuthorizedKeysPathModesAndNotInHome(t *testing.T) {
	if p := ResolveAuthorizedKeysPath(); strings.Contains(p, "/home/"+SupportSSHUser+"/.ssh") {
		t.Fatalf("must not use home authorized_keys: %q", p)
	}
	if !strings.HasPrefix(ResolveAuthorizedKeysPath(), authorizedKeysDirRoot) {
		t.Fatalf("path=%q", ResolveAuthorizedKeysPath())
	}
	testHostEnv(t)
	line := "restrict,expiry-time=\"20261117150000Z\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFrXwXOQ9EPhdW3sThw6HqGZ0+J5Ad3VNQvGGKhXvBwy"
	homeAK := filepath.Join(t.TempDir(), "home", ".ssh", "authorized_keys")
	t.Setenv("AMASTAN_BREAKGLASS_AUTHORIZED_KEYS", filepath.Join(t.TempDir(), "etc", SupportSSHUser))
	t.Setenv("AMASTAN_BREAKGLASS_AUTHORIZED_KEYS_DIR", filepath.Dir(os.Getenv("AMASTAN_BREAKGLASS_AUTHORIZED_KEYS")))
	if err := os.MkdirAll(filepath.Dir(homeAK), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := OpenSSH(line, "10.0.2.15"); err != nil {
		t.Fatal(err)
	}
	akPath := ResolveAuthorizedKeysPath()
	st, err := os.Stat(akPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != authorizedKeysMode {
		t.Fatalf("authorized_keys mode=%o want %o", st.Mode().Perm(), authorizedKeysMode)
	}
	dirSt, err := os.Stat(ResolveAuthorizedKeysDir())
	if err != nil {
		t.Fatal(err)
	}
	if dirSt.Mode().Perm() != authorizedKeysDirMode {
		t.Fatalf("dir mode=%o want %o", dirSt.Mode().Perm(), authorizedKeysDirMode)
	}
	if _, err := os.Stat(homeAK); err == nil {
		t.Fatal("unexpected home authorized_keys")
	}
}
