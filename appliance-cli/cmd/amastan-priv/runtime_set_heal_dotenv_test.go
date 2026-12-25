package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
)

// F-141: runtime-set rewrites .env when it differs from runtime.env, even if runtime.env
// already holds the value.
func TestRuntimeSetHealsDifferingDotenv(t *testing.T) {
	restoreEnvAfterRun(t)
	root := livePrivTestRoot(t)
	etc := filepath.Join(root, "etc", "amastan")
	opt := filepath.Join(root, "opt", "amastan")
	for _, d := range []string{etc, opt} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(etc, "setup.done"), []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// runtime.env already has the value; .env disagrees.
	if err := os.WriteFile(filepath.Join(etc, "runtime.env"), []byte("SWG_SSO_ENABLED='1'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dotenvPath := filepath.Join(opt, ".env")
	if err := os.WriteFile(dotenvPath, []byte("SWG_SSO_ENABLED='0'\nREDIS_PASSWORD='fixture'\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if code := run([]string{"runtime-set", "SWG_SSO_ENABLED=1"}); code != 0 {
		t.Fatalf("runtime-set exit %d", code)
	}
	body, err := os.ReadFile(dotenvPath)
	if err != nil {
		t.Fatal(err)
	}
	got := string(body)
	if strings.Contains(got, "SWG_SSO_ENABLED='0'") || strings.Contains(got, "SWG_SSO_ENABLED=0\n") {
		t.Fatalf(".env still has the old value: %s", body)
	}
	if !strings.Contains(got, "SWG_SSO_ENABLED=1") && !strings.Contains(got, "SWG_SSO_ENABLED='1'") {
		t.Fatalf(".env was not healed to match runtime.env: %s", body)
	}
}

func TestRuntimeKeysIncludePilotHTTP(t *testing.T) {
	// F-109: break-glass valve settings are accepted by runtime-set.
	for _, kv := range []string{"PILOT_HTTP_STRICT=1", "PILOT_HTTP_VALVE_DEVICES=dev-1"} {
		if err := priv.Parse(priv.VerbRuntimeSet, []string{kv}); err != nil {
			t.Fatalf("%s must be an allowed runtime-set key (F-109): %v", kv, err)
		}
	}
}
