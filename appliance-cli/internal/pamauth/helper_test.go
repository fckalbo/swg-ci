package pamauth

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/sessionlock"
)

func TestHelperVerifierUnavailable(t *testing.T) {
	h := NewHelperVerifier("")
	_, err := h.VerifyPassword(sessionlock.ConsoleUser, "x")
	if err != sessionlock.ErrAuthenticatorUnavailable {
		t.Fatalf("got %v", err)
	}
}

func TestHelperVerifierExec(t *testing.T) {
	helper := filepath.Join(t.TempDir(), "pam-fake")
	script := `#!/bin/sh
read line
if [ "$line" = "good" ]; then exit 0; fi
exit 1
`
	if err := os.WriteFile(helper, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	v := NewHelperVerifier(helper)
	ok, err := v.VerifyPassword("amastan", "good")
	if err != nil || !ok {
		t.Fatalf("good: ok=%v err=%v", ok, err)
	}
	ok, err = v.VerifyPassword("amastan", "bad")
	if err != nil || ok {
		t.Fatalf("bad: ok=%v err=%v", ok, err)
	}
	if _, err := exec.LookPath(helper); err != nil {
		t.Fatal(err)
	}
}
