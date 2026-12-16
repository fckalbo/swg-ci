package diskencrypt

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeStatusProbeBin(t *testing.T, bin, name, body string) {
	t.Helper()
	p := filepath.Join(bin, name)
	if err := os.WriteFile(p, []byte("#!/usr/bin/env bash\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func emptyStateForProbe(t *testing.T) (root string) {
	t.Helper()
	root = t.TempDir()
	st := State{Version: StateVersion}
	if err := SaveState(root, st); err != nil {
		t.Fatal(err)
	}
	return root
}

// W4-HW-d r6 P2+P4: successful not-encrypted probe must not look like "off".
func TestFromStateProbeNotEncryptedThreeState(t *testing.T) {
	bin := t.TempDir()
	writeStatusProbeBin(t, bin, "findmnt", `echo /dev/sda1`)
	writeStatusProbeBin(t, bin, "lsblk", `case "$*" in
  "-ndo TYPE /dev/sda1") echo part;;
  *) exit 1;;
esac`)
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	root := emptyStateForProbe(t)
	pub := FromStateRoot(State{Version: StateVersion}, root)
	if pub.EncryptionOn {
		t.Fatalf("not encrypted must not set EncryptionOn: %+v", pub)
	}
	if pub.EncryptionState != EncryptionStateNotEncrypted {
		t.Fatalf("want encryption_state=%q, got %+v", EncryptionStateNotEncrypted, pub)
	}
	line, err := StatusHuman(root)
	if err != nil {
		t.Fatal(err)
	}
	if line != "disk encryption: not encrypted" {
		t.Fatalf("StatusHuman want 'disk encryption: not encrypted', got %q", line)
	}
	if strings.Contains(line, "off") {
		t.Fatalf("must not say off: %q", line)
	}
}

// W4-HW-d r6 P2: probe error is unknown, never "off"/not-encrypted.
func TestFromStateProbeErrorUnknownThreeState(t *testing.T) {
	bin := t.TempDir()
	writeStatusProbeBin(t, bin, "findmnt", `echo /dev/sda1`)
	writeStatusProbeBin(t, bin, "lsblk", `exit 1`)
	t.Setenv("PATH", bin) // no system lsblk

	root := emptyStateForProbe(t)
	pub := FromStateRoot(State{Version: StateVersion}, root)
	if pub.EncryptionOn {
		t.Fatalf("probe error must not set EncryptionOn: %+v", pub)
	}
	if pub.EncryptionState != EncryptionStateUnknown {
		t.Fatalf("want encryption_state=%q, got %+v", EncryptionStateUnknown, pub)
	}
	if strings.TrimSpace(pub.EncryptionReason) == "" {
		t.Fatalf("unknown must carry a reason: %+v", pub)
	}
	line, err := StatusHuman(root)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(line, "disk encryption: unknown (") || !strings.HasSuffix(line, ")") {
		t.Fatalf("StatusHuman want unknown (<reason>), got %q", line)
	}
	if strings.Contains(line, "off") || strings.Contains(line, "not encrypted") {
		t.Fatalf("probe error must not look like off/not-encrypted: %q", line)
	}

	raw, err := json.Marshal(pub)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"encryption_state":"unknown"`) {
		t.Fatalf("JSON must expose encryption_state=unknown, got %s", raw)
	}
}

// W4-HW-d r6: state with unlock step stays encrypted without relying on live probe.
func TestFromStateEncryptedFromEnrolmentSteps(t *testing.T) {
	root := t.TempDir()
	st := State{
		Version:  StateVersion,
		Device:   "/dev/vda3",
		TPM:      "present",
		Steps:    map[string]StepRecord{StepUnlockBootstrap: {CompletedAt: time.Now().UTC()}},
		Keyslots: map[string]string{"bootstrap": "temporary"},
	}
	if err := SaveState(root, st); err != nil {
		t.Fatal(err)
	}
	// Break live probe so encryption_state must come from enrolment state, not RootSourceDevice.
	bin := t.TempDir()
	writeStatusProbeBin(t, bin, "findmnt", `exit 1`)
	t.Setenv("PATH", bin)

	pub := FromStateRoot(st, root)
	if !pub.EncryptionOn || pub.EncryptionState != EncryptionStateEncrypted {
		t.Fatalf("enrolment unlock step must be encrypted: %+v", pub)
	}
	line, err := StatusHuman(root)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(line, "disk encryption: on") {
		t.Fatalf("encrypted StatusHuman want on…, got %q", line)
	}
}
