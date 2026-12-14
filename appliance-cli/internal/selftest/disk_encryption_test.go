package selftest

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

func TestDiskEncryptionSkipWhenUnset(t *testing.T) {
	root := t.TempDir()
	r := &Runner{DiskEncryptRoot: root}
	c := r.DiskEncryption()
	if c.Status != Skip {
		t.Fatalf("expected skip, got %+v", c)
	}
}

func TestDiskEncryptionFailUnencryptedWhenRequiredMarker(t *testing.T) {
	root := t.TempDir()
	marker := filepath.Join(root, "etc", "amastan", "disk-encryption-required")
	if err := os.MkdirAll(filepath.Dir(marker), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(marker, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	r := &Runner{DiskEncryptRoot: root}
	c := r.DiskEncryption()
	if c.Status != Fail {
		t.Fatalf("expected fail without LUKS when required, got %+v", c)
	}
}

func TestDiskEncryptionBootstrapFailWhenSetupDone(t *testing.T) {
	root := t.TempDir()
	st := diskencrypt.State{
		TPM:              "present",
		UnlockMethod:     "tpm",
		BootstrapRemoved: false,
		SetupDone:        true,
		Steps: map[string]diskencrypt.StepRecord{
			diskencrypt.StepUnlockBootstrap: {CompletedAt: time.Now().UTC()},
		},
		Keyslots: map[string]string{"bootstrap": "temporary-bootstrap"},
	}
	if err := diskencrypt.SaveState(root, st); err != nil {
		t.Fatal(err)
	}
	_ = filepath.Join(root, diskencrypt.StateRelPath)
	r := &Runner{DiskEncryptRoot: root}
	c := r.DiskEncryption()
	if c.Status != Fail || c.AmsCode != "AMS-8002" {
		t.Fatalf("got %+v", c)
	}
}

// rc10: after a real enrolment the state holds keyslots.bootstrap = "removed"
// and bootstrap_removed = true; ST-19 must not report the slot as mapped.
func TestDiskEncryptionBootstrapRemovedRecordPasses(t *testing.T) {
	root := t.TempDir()
	st := diskencrypt.State{
		TPM:              "present",
		UnlockMethod:     "tpm",
		BootstrapRemoved: true,
		SetupDone:        true,
		Steps: map[string]diskencrypt.StepRecord{
			diskencrypt.StepUnlockBootstrap: {CompletedAt: time.Now().UTC()},
		},
		Keyslots: map[string]string{"bootstrap": "removed", "recovery": "enrolled", "tpm": "clevis"},
	}
	if err := diskencrypt.SaveState(root, st); err != nil {
		t.Fatal(err)
	}
	c := (&Runner{DiskEncryptRoot: root}).DiskEncryption()
	if c.AmsCode == "AMS-8002" {
		t.Fatalf("removed bootstrap slot reported as mapped: %+v", c)
	}
}
