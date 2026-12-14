package diskencrypt

import (
	"os"
	"path/filepath"
	"testing"
)

func TestRunScriptStepRefusesTestEnvOnProduction(t *testing.T) {
	t.Setenv("AMASTAN_SKIP_INITRAMFS", "1")
	dir := t.TempDir()
	script := filepath.Join(dir, "fail-if-called.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AMASTAN_DISK_ENROL_SCRIPT", script)
	r := Runner{ScriptPath: script, DisposableVM: false}
	err := r.RunScriptStep(StepUnlockBootstrap)
	if err == nil {
		t.Fatal("expected refusal when test env set on production runner")
	}
}
