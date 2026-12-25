package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/sessionlock"
)

func TestConsolePasswordInstallWritesRootOnlyHash(t *testing.T) {
	restoreEnvAfterRun(t)
	root := livePrivTestRoot(t)
	hash, err := sessionlock.HashPassword("BatteryStaple2Horse")
	if err != nil {
		t.Fatal(err)
	}
	staging := "/run/amastan/console-password.staging"
	if err := os.MkdirAll(filepath.Join(root, "run/amastan"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, staging), []byte(hash+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"console-password-install", staging}); code != 0 {
		t.Fatalf("code=%d", code)
	}
	dest := filepath.Join(root, "etc/amastan/console-password.argon2")
	fi, err := os.Stat(dest)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("dest: %v %v", fi, err)
	}
	if ok, err := (sessionlock.FilePasswordVerifier{Path: dest}).VerifyPassword(sessionlock.ConsoleUser, "BatteryStaple2Horse"); !ok || err != nil {
		t.Fatalf("verify ok=%v err=%v", ok, err)
	}
	if _, err := os.Stat(filepath.Join(root, staging)); !os.IsNotExist(err) {
		t.Fatal("staging must be removed")
	}
}

func TestConsolePasswordInstallRejectsPlaintext(t *testing.T) {
	restoreEnvAfterRun(t)
	root := livePrivTestRoot(t)
	staging := "/run/amastan/console-password.staging"
	_ = os.MkdirAll(filepath.Join(root, "run/amastan"), 0o700)
	_ = os.WriteFile(filepath.Join(root, staging), []byte("BatteryStaple2Horse\n"), 0o600)
	if code := run([]string{"console-password-install", staging}); code == 0 {
		t.Fatal("plaintext must be refused")
	}
	if _, err := os.Stat(filepath.Join(root, "etc/amastan/console-password.argon2")); !os.IsNotExist(err) {
		t.Fatal("nothing must be installed")
	}
	if code := run([]string{"console-password-install", "/etc/shadow"}); code != 2 {
		t.Fatalf("path outside /run/amastan: code=%d", code)
	}
}
