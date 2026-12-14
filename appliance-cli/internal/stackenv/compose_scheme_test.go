package stackenv

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// rc10: Apply asked for https while the install root's .env still said http; a
// `local ADMIN_UI_SCHEME` in the helper hid the passed value, the HTTPS overlay
// (Admin UI certificate mount) was left out and admin-ui crash-looped.
func TestCommunityComposeCmdForSchemeBeatsStaleDotenv(t *testing.T) {
	repo, err := FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	AssertRepoDotenvAbsent(t, repo)
	installRoot := LinkInstallRootForTest(t, repo)
	if err := os.WriteFile(filepath.Join(installRoot, ".env"), []byte("ADMIN_UI_SCHEME='http'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AMASTAN_RUNTIME_ENV_FORCE", filepath.Join(t.TempDir(), "runtime.env"))
	cmd, err := CommunityComposeCmdForScheme(installRoot, "community-standard", "https")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cmd, "compose/admin-ui-https.yml") {
		t.Fatalf("https requested but HTTPS overlay missing:\n%s", cmd)
	}
	cmd, err = CommunityComposeCmdForScheme(installRoot, "community-standard", "http")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(cmd, "compose/admin-ui-https.yml") {
		t.Fatalf("http requested but HTTPS overlay present:\n%s", cmd)
	}
}
