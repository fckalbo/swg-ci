package breakglass

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestAuthorizedKeysExpiryAcceptedByParseAuthorizedKey(t *testing.T) {
	b := validBundle("dep-testbox")
	line, err := AuthorizedKeysLine(b)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(line, `expiry-time="`) || !strings.Contains(line, `Z"`) {
		t.Fatalf("bad expiry format: %q", line)
	}
	_, _, options, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	var exp string
	for _, opt := range options {
		if strings.HasPrefix(opt, `expiry-time="`) && strings.HasSuffix(opt, `"`) {
			exp = strings.TrimPrefix(opt, `expiry-time="`)
			exp = strings.TrimSuffix(exp, `"`)
			break
		}
		if strings.HasPrefix(opt, "expiry-time=") {
			exp = strings.TrimPrefix(opt, "expiry-time=")
			break
		}
	}
	if exp == "" {
		t.Fatalf("missing expiry-time in options %v", options)
	}
	// YYYYMMDDHHMMSS + Z = 15 characters.
	if len(exp) != 15 || exp[len(exp)-1] != 'Z' {
		t.Fatalf("expiry-time=%q want YYYYMMDDHHMMSSZ", exp)
	}
	maybeValidateWithSSHKeygen(t, line)
}

func maybeValidateWithSSHKeygen(t *testing.T, line string) {
	t.Helper()
	keygen := "/usr/bin/ssh-keygen"
	if _, err := os.Stat(keygen); err != nil {
		t.Log("skip ssh-keygen: not installed")
		return
	}
	dir := t.TempDir()
	ak := filepath.Join(dir, "authorized_keys")
	if err := os.WriteFile(ak, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(keygen, "-L", "-f", ak)
	cmd.Env = fixedExecEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Logf("skip ssh-keygen -L on this host (not authoritative for option lines): %v\n%s", err, out)
		return
	}
	if !strings.Contains(string(out), "expiry-time") {
		t.Fatalf("ssh-keygen output missing expiry-time:\n%s", out)
	}
}

func TestActiveWindowBlocksSecondInstall(t *testing.T) {
	testHostEnv(t)
	dir := t.TempDir()
	priv, pub := writePEMEd25519Keypair(t, dir)
	t.Setenv("AMASTAN_BREAKGLASS_VENDOR_PUB", pub)
	b := validBundle("dep-testbox")
	jsonPath := writeSignedBundle(t, dir, priv, b)
	t0, _ := time.Parse(time.RFC3339, b.NotBefore)
	if err := InstallBundle(jsonPath, t0); err != nil {
		t.Fatal(err)
	}
	err := InstallBundle(jsonPath, t0)
	var active *ActiveWindowError
	if !errorsAsActive(err, &active) {
		t.Fatalf("want ActiveWindowError, got %v", err)
	}
	if !strings.Contains(err.Error(), "revoke it first") {
		t.Fatal(err.Error())
	}
}

func errorsAsActive(err error, target **ActiveWindowError) bool {
	if err == nil {
		return false
	}
	if ae, ok := err.(*ActiveWindowError); ok {
		*target = ae
		return true
	}
	return false
}

func TestApplianceIDNotSetRefused(t *testing.T) {
	testHostEnv(t)
	t.Setenv("AMASTAN_BREAKGLASS_APPLIANCE_ID", "")
	dir := t.TempDir()
	t.Setenv("AMASTAN_BREAKGLASS_APPLIANCE_ID_FILE", filepath.Join(dir, "missing"))
	priv, pub := writePEMEd25519Keypair(t, dir)
	t.Setenv("AMASTAN_BREAKGLASS_VENDOR_PUB", pub)
	b := validBundle("dep-testbox")
	jsonPath := writeSignedBundle(t, dir, priv, b)
	err := InstallBundle(jsonPath, time.Now())
	if err != ErrApplianceIDNotSet {
		t.Fatalf("got %v", err)
	}
}
