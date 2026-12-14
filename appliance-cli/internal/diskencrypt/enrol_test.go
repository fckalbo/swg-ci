package diskencrypt

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrepareRecoveryPendingIdempotent(t *testing.T) {
	dir := t.TempDir()
	c1, err := PrepareRecoveryPending(dir)
	if err != nil {
		t.Fatal(err)
	}
	c2, err := PrepareRecoveryPending(dir)
	if err != nil {
		t.Fatal(err)
	}
	if c1 != c2 {
		t.Fatalf("second prepare regenerated code: %q vs %q", c1, c2)
	}
	data, err := os.ReadFile(PendingRecoveryPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != c1 {
		t.Fatalf("pending file bytes must match code exactly (no newline)")
	}
}

func TestRecoveryHashOnlyAfterSuccessfulAddRecovery(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "disposable-vm-test")
	if err := os.WriteFile(p, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	SetDisposableMarkerPathForTest(p)
	t.Cleanup(ClearDisposableMarkerOverrideForTest)
	code, err := PrepareRecoveryPending(dir)
	if err != nil {
		t.Fatal(err)
	}
	failScript := filepath.Join(dir, "fail.sh")
	if err := os.WriteFile(failScript, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	r := Runner{
		Root:         dir,
		ScriptPath:   failScript,
		DisposableVM: true,
	}
	if err := RunEnrolStep(r, StepAddRecovery); err == nil {
		t.Fatal("expected script failure")
	}
	hashPath := filepath.Join(dir, recoveryHashRel)
	if _, err := os.Stat(hashPath); !os.IsNotExist(err) {
		t.Fatal("hash must not be written when add-recovery fails")
	}
	okScript := filepath.Join(dir, "ok.sh")
	if err := os.WriteFile(okScript, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	r.ScriptPath = okScript
	if err := RunEnrolStep(r, StepAddRecovery); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(hashPath); err != nil {
		t.Fatalf("hash should exist after success: %v", err)
	}
	_ = code
}
