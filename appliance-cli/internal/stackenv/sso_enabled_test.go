package stackenv

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpgradeDefaultAddsSWGSSOEnabledOnce(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	if err := os.WriteFile(path, []byte("REDIS_PASSWORD=x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	added, logs, err := EnsureUpgradeDefaults(path)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, k := range added {
		if k == "SWG_SSO_ENABLED" {
			found = true
		}
	}
	if !found {
		t.Fatal("expected SWG_SSO_ENABLED to be added on upgrade when missing")
	}
	joined := strings.Join(logs, "\n")
	if !strings.Contains(joined, "SWG_SSO_ENABLED") {
		t.Fatalf("expected a log line naming SWG_SSO_ENABLED, got %q", joined)
	}
	body, _ := os.ReadFile(path)
	if !strings.Contains(string(body), "SWG_SSO_ENABLED=1") && !strings.Contains(string(body), "SWG_SSO_ENABLED='1'") {
		t.Fatalf("want SWG_SSO_ENABLED=1 in .env, got %s", body)
	}
	// Second call must not change an existing value.
	if err := os.WriteFile(path, []byte("SWG_SSO_ENABLED=0\nREDIS_PASSWORD=x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	added2, _, err := EnsureUpgradeDefaults(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range added2 {
		if k == "SWG_SSO_ENABLED" {
			t.Fatal("must not re-add or change existing SWG_SSO_ENABLED")
		}
	}
	body2, _ := os.ReadFile(path)
	if !strings.Contains(string(body2), "SWG_SSO_ENABLED=0") {
		t.Fatal("existing SWG_SSO_ENABLED=0 was changed")
	}
}

func TestNewInstallSSODefaultFromDirectory(t *testing.T) {
	if SSOEnabledForNewInstall(false, "") != "0" {
		t.Fatal("skipped directory → SSO off")
	}
	if SSOEnabledForNewInstall(true, "") != "0" {
		t.Fatal("empty URL → SSO off")
	}
	if SSOEnabledForNewInstall(false, "ldaps://dc.example") != "1" {
		t.Fatal("directory URL → SSO on")
	}
}
