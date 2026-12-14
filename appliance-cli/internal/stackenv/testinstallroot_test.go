package stackenv

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestInstallRootDoesNotLinkConfig (F-135): the disposable install root must never
// symlink config/ into the checkout, so EnsureJWTKeypair and friends cannot write
// config/jwt/*.pem into the real tree.
func TestInstallRootDoesNotLinkConfig(t *testing.T) {
	repo, err := FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	root := LinkInstallRootForTest(t, repo)

	cfgLink := filepath.Join(root, "config")
	st, err := os.Lstat(cfgLink)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("test install root config/ is a symlink into the checkout (F-135)")
	}
	if !st.IsDir() {
		t.Fatalf("test install root config/ is %v, want a real directory", st.Mode())
	}

	real, err := filepath.EvalSymlinks(cfgLink)
	if err != nil {
		t.Fatal(err)
	}
	repoReal, err := filepath.EvalSymlinks(repo)
	if err != nil {
		t.Fatal(err)
	}
	if real == filepath.Join(repoReal, "config") ||
		strings.HasPrefix(real+string(os.PathSeparator), filepath.Join(repoReal, "config")+string(os.PathSeparator)) {
		t.Fatalf("test install root config/ resolves into the checkout: %s", real)
	}

	// Writing under the test root's config/jwt must leave the checkout's config/jwt untouched.
	jwtCheckout := filepath.Join(repo, "config", "jwt")
	before := snapshotDirForTest(t, jwtCheckout)

	EnableDisposableVMForTest(t)
	t.Setenv("AMASTAN_INSTALL_ROOT", root)
	if got := InstallRoot(); got != root {
		t.Fatalf("InstallRoot()=%s, want test root %s", got, root)
	}
	if err := EnsureInstallDirs(); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(JWTDir(), "w3a-f135-marker.pem")
	if err := os.WriteFile(marker, []byte("not-a-real-key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if after := snapshotDirForTest(t, jwtCheckout); after != before {
		t.Fatalf("the checkout's config/jwt changed after a write under the test root:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}
