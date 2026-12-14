package stackenv

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// F-139: a failure while staging leaves every previous file in place (directory swap).
func TestWriteServiceSecretsAtomicSwapKeepsOldOnInjectedFailure(t *testing.T) {
	root := t.TempDir()
	if err := WriteServiceSecrets(root, serviceSecretsFixtureVars()); err != nil {
		t.Fatal(err)
	}
	before := readServiceSecret(t, root, "cert-rotator.env")
	if before == "" {
		t.Fatal("fixture did not write cert-rotator.env")
	}

	// Fail after the first staged file: the live secrets/ directory must be unchanged.
	serviceSecretsFailAfterStaging = 1
	t.Cleanup(func() { serviceSecretsFailAfterStaging = 0 })

	vars := serviceSecretsFixtureVars()
	vars["CERT_ROTATOR_API_TOKEN"] = "fixture-rotator-token-NEW"
	err := WriteServiceSecrets(root, vars)
	if err == nil {
		t.Fatal("injected staging failure must surface")
	}
	if !strings.Contains(err.Error(), "injected") && !strings.Contains(err.Error(), "staging") {
		// Accept any error; the contract is the on-disk files.
		t.Logf("staging error: %v", err)
	}
	if got := readServiceSecret(t, root, "cert-rotator.env"); got != before {
		t.Fatalf("live secrets changed after a failed swap:\n got %q\nwant %q", got, before)
	}
	// No half-applied .next directory left behind as the live name.
	if _, err := os.Lstat(filepath.Join(root, "secrets.next")); err == nil {
		t.Fatal("secrets.next must not remain after a failed write")
	}
}

// F-140: the Go writer already refuses a symlinked secrets/; keep that.
func TestWriteServiceSecretsRefusesSymlinkedSecretsDir(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "elsewhere")
	if err := os.MkdirAll(target, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, ServiceSecretsDirName)
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	err := WriteServiceSecrets(root, serviceSecretsFixtureVars())
	if err == nil {
		t.Fatal("symlinked secrets/ must be refused")
	}
	if !strings.Contains(err.Error(), "symbolic link") && !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("error must name the symlink refusal: %v", err)
	}
}
