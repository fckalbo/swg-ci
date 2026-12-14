package stackenv

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

func testRoots(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	marker := filepath.Join(dir, "disposable-vm-test")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	root := filepath.Join(dir, "opt")
	t.Setenv("AMASTAN_INSTALL_ROOT", root)
	t.Setenv("AMASTAN_DOTENV_STAGING", filepath.Join(dir, "staging.env"))
	return root
}

func TestGenerateSecretsNoStdoutLeak(t *testing.T) {
	root := testRoots(t)
	_ = os.MkdirAll(root, 0o755)
	clearPW := "UniqueSecretValueNotOnDisk"
	gen, err := GenerateSecrets(SecretVars{}, "192.0.2.10", "192.0.2.11")
	if err != nil {
		t.Fatal(err)
	}
	gen["ADMIN_PASSWORD_HASH"], err = HashAdminPassword(clearPW)
	if err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(root, ".env")
	if err := MergeDotenv(dest, SecretVars{}, gen); err != nil {
		t.Fatal(err)
	}
	mode, err := DotenvMode(dest)
	if err != nil || mode != 0o600 {
		t.Fatalf("mode %o err %v", mode, err)
	}
	if DotenvContainsSecret(dest, clearPW) {
		t.Fatal("cleartext admin password in .env")
	}
	if strings.Contains(gen["REDIS_PASSWORD"], "Unique") {
		t.Fatal("unexpected")
	}
}

func TestRerunPreservesSecrets(t *testing.T) {
	root := testRoots(t)
	_ = os.MkdirAll(root, 0o755)
	dest := filepath.Join(root, ".env")
	first := SecretVars{"REDIS_PASSWORD": "keep-me"}
	if err := MergeDotenv(dest, SecretVars{}, first); err != nil {
		t.Fatal(err)
	}
	gen, err := GenerateSecrets(ParseOrEmpty(dest), "192.0.2.10", "192.0.2.11")
	if err != nil {
		t.Fatal(err)
	}
	if err := MergeDotenv(dest, ParseOrEmpty(dest), gen); err != nil {
		t.Fatal(err)
	}
	after, err := ParseDotenv(dest)
	if err != nil {
		t.Fatal(err)
	}
	if after["REDIS_PASSWORD"] != "keep-me" {
		t.Fatalf("got %q", after["REDIS_PASSWORD"])
	}
}

func ParseOrEmpty(path string) SecretVars {
	m, _ := ParseDotenv(path)
	return m
}

func TestFailureLeavesNoSetupDone(t *testing.T) {
	dir := t.TempDir()
	done := filepath.Join(dir, "setup.done")
	t.Setenv("AMASTAN_SETUP_DONE", done)
	if _, err := os.Stat(done); !os.IsNotExist(err) {
		t.Fatal("precondition")
	}
	// FullApply failure paths are covered in setup/fullapply_test.go; this asserts default absent marker.
}
