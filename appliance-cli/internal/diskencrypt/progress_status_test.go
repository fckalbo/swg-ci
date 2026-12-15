package diskencrypt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStatusHumanReadsReencryptProgressFile(t *testing.T) {
	root := t.TempDir()
	st := State{
		Version:      StateVersion,
		TPM:          "present",
		UnlockMethod: "tpm",
		Device:       "/dev/vda3",
		Steps:        map[string]StepRecord{StepUnlockBootstrap: {CompletedAt: time.Now().UTC()}},
		Reencrypt:    ReencryptState{Started: true, Completed: false},
	}
	if err := SaveState(root, st); err != nil {
		t.Fatal(err)
	}
	progDir := filepath.Join(root, "run", "amastan")
	if err := os.MkdirAll(progDir, 0o755); err != nil {
		t.Fatal(err)
	}
	line := `{"type":"progress","device_bytes":50,"device_size":100,"percent_complete":50.0}`
	if err := os.WriteFile(filepath.Join(progDir, "reencrypt-progress.json"), []byte(line+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := StatusHuman(root)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "measuring") {
		t.Fatalf("status must read measured progress, got %q", out)
	}
	if !strings.Contains(out, "50") {
		t.Fatalf("status must show measured percent/bytes, got %q", out)
	}
}

func TestLoadReencryptProgressFileMeasured(t *testing.T) {
	root := t.TempDir()
	progDir := filepath.Join(root, "run", "amastan")
	if err := os.MkdirAll(progDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(progDir, "reencrypt-progress.json"),
		[]byte(`{"type":"progress","device_bytes":25,"device_size":100,"percent_complete":25.0}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	p, err := LoadReencryptProgress(root)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Measured {
		t.Fatalf("LoadReencryptProgress must return measured progress, got %+v", p)
	}
	if p.Percent < 24.9 || p.Percent > 25.1 {
		t.Fatalf("percent=%v", p.Percent)
	}
}
