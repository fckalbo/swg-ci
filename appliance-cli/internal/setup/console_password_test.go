package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/plan"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/sessionlock"
)

// B6.6: Setup asks for a console password; apply must keep its hash so the
// console can be unlocked with it (before, it was validated and discarded).
func TestFullApplyStoresConsolePasswordHash(t *testing.T) {
	d, dir, _ := fullapplyFixture(t)
	consolePW := d.Accounts.ConsolePassword
	runner := &plan.FakeRunner{}
	if _, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: runner, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"}); err != nil {
		t.Fatal(err)
	}
	called := false
	for _, c := range runner.Calls {
		if c.Verb == "console-password-install" {
			called = true
		}
	}
	if !called {
		t.Fatal("console-password-install not recorded")
	}
	hashPath := filepath.Join(dir, "console-password.argon2")
	fi, err := os.Stat(hashPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	body, _ := os.ReadFile(hashPath)
	if strings.Contains(string(body), consolePW) || !strings.HasPrefix(string(body), "$argon2id$") {
		t.Fatalf("hash file content wrong: %q", body)
	}
	v := sessionlock.FilePasswordVerifier{Path: hashPath}
	if ok, err := v.VerifyPassword(sessionlock.ConsoleUser, consolePW); err != nil || !ok {
		t.Fatalf("console password does not verify: ok=%v err=%v", ok, err)
	}
	if ok, _ := v.VerifyPassword(sessionlock.ConsoleUser, consolePW+"x"); ok {
		t.Fatal("wrong password verified")
	}
}

func TestFullApplyRequiresConsolePassword(t *testing.T) {
	d, _, _ := fullapplyFixture(t)
	d.Accounts.ConsolePassword = ""
	_, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: &plan.FakeRunner{}, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"})
	if err == nil || !strings.Contains(err.Error(), "console password") {
		t.Fatalf("err=%v", err)
	}
}
