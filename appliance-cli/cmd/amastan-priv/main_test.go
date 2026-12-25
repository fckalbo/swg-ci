package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

func TestDryRunKnownVerb(t *testing.T) {
	restoreEnvAfterRun(t)
	marker := filepath.Join(t.TempDir(), "disposable-vm-test")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	t.Setenv("AMASTAN_PRIV_DRY", "1")
	dir := t.TempDir()
	audit := filepath.Join(dir, "priv.log")
	t.Setenv("AMASTAN_PRIV_AUDIT", audit)
	if code := run([]string{"runtime-set", "START_POLICY=recommended"}); code != 0 {
		t.Fatalf("code=%d", code)
	}
	body, err := os.ReadFile(audit)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "verb=runtime-set") || !strings.Contains(string(body), "result=ok") {
		t.Fatal(string(body))
	}
}

func TestRejectUnknownVerb(t *testing.T) {
	restoreEnvAfterRun(t)
	if code := run([]string{"bash", "-c", "id"}); code != 2 {
		t.Fatalf("code=%d", code)
	}
}

func TestLiveRuntimeRejectsBadFailMode(t *testing.T) {
	restoreEnvAfterRun(t)
	root := t.TempDir()
	t.Setenv("AMASTAN_PRIV_LIVE_ROOT", root)
	t.Setenv("AMASTAN_PRIV_DRY", "")
	t.Setenv("AMASTAN_PRIV_AUDIT", filepath.Join(root, "priv.log"))
	if code := run([]string{"runtime-set", "FAIL_MODE=bogus"}); code != 2 {
		t.Fatalf("code=%d", code)
	}
}

func TestLiveSetHostnameUnderTestRoot(t *testing.T) {
	restoreEnvAfterRun(t)
	root := t.TempDir()
	marker := filepath.Join(root, "disposable-vm-test")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	t.Setenv("AMASTAN_PRIV_LIVE_ROOT", root)
	t.Setenv("AMASTAN_PRIV_DRY", "")
	t.Setenv("AMASTAN_PRIV_AUDIT", filepath.Join(root, "priv.log"))
	if code := run([]string{"set-hostname", "swg01"}); code != 0 {
		t.Fatalf("code=%d", code)
	}
	data, err := os.ReadFile(filepath.Join(root, "etc/hostname"))
	if err != nil || strings.TrimSpace(string(data)) != "swg01" {
		t.Fatalf("%v %q", err, data)
	}
}
