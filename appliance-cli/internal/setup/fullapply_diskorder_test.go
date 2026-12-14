package setup

// W2-M (F-068): every copy of an appliance image starts with the same factory disk key. Setup's
// Storage step re-encrypts the disk with a new volume key and removes the factory key slot;
// the enrolment records "finalize" only after that. FullApply is where Setup writes its secrets
// (.env, JWT keypair, console and boot-menu hashes, runtime.env, setup.done), so it must refuse
// before its first write unless the enrolment is finalized, whatever the draft says.

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/plan"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

const (
	w2mFPBefore = "1111111111111111111111111111111111111111111111111111111111111111"
	w2mFPAfter  = "2222222222222222222222222222222222222222222222222222222222222222"
)

// finalizedDiskState is what a real enrolment leaves behind (no secrets in it).
func finalizedDiskState(at time.Time) diskencrypt.State {
	steps := map[string]diskencrypt.StepRecord{}
	for _, s := range diskencrypt.StepOrder {
		steps[s] = diskencrypt.StepRecord{CompletedAt: at}
	}
	return diskencrypt.State{
		Device:           "/dev/vda3",
		Mapper:           "cryptroot",
		TPM:              "present",
		PCRs:             []string{"7"},
		Steps:            steps,
		BootstrapRemoved: true,
		UnlockMethod:     "tpm",
		SetupDone:        true,
		Reencrypt: diskencrypt.ReencryptState{
			Started:               true,
			Completed:             true,
			VolumeKeySHA256Before: w2mFPBefore,
			VolumeKeySHA256After:  w2mFPAfter,
			UpdatedAt:             at,
		},
	}
}

// setDiskState replaces the fixture's disk-encryption.json (nil: no file at all).
func setDiskState(t *testing.T, st *diskencrypt.State) string {
	t.Helper()
	root := os.Getenv("AMASTAN_DISK_ENCRYPT_ROOT")
	if root == "" {
		t.Fatal("fixture did not set AMASTAN_DISK_ENCRYPT_ROOT")
	}
	path := diskencrypt.StatePath(root)
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if st != nil {
		if err := diskencrypt.SaveState(root, *st); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

type w2mStamp struct {
	size int64
	mod  time.Time
}

// snapshotFiles lists regular files under each root (symlinks are not followed: the
// install root links the repo tree).
func snapshotFiles(t *testing.T, roots ...string) map[string]w2mStamp {
	t.Helper()
	out := map[string]w2mStamp{}
	for _, r := range roots {
		_ = filepath.WalkDir(r, func(p string, e fs.DirEntry, err error) error {
			if err != nil || e.IsDir() || e.Type()&fs.ModeSymlink != 0 {
				return nil
			}
			fi, err := e.Info()
			if err != nil {
				return nil
			}
			out[p] = w2mStamp{size: fi.Size(), mod: fi.ModTime()}
			return nil
		})
	}
	return out
}

func diffFiles(before, after map[string]w2mStamp) []string {
	var changed []string
	for p, a := range after {
		if b, ok := before[p]; !ok {
			changed = append(changed, "new "+p)
		} else if b != a {
			changed = append(changed, "changed "+p)
		}
	}
	for p := range before {
		if _, ok := after[p]; !ok {
			changed = append(changed, "removed "+p)
		}
	}
	sort.Strings(changed)
	return changed
}

// assertRefusedBeforeAnyWrite runs FullApply and requires a "step storage" refusal with no file
// written or changed and no privileged verb run.
func assertRefusedBeforeAnyWrite(t *testing.T, d Draft, dir, envPath, wantInErr string) {
	t.Helper()
	installRoot := os.Getenv("AMASTAN_INSTALL_ROOT")
	roots := []string{dir, filepath.Dir(envPath), installRoot, stackenv.JWTDir()}
	before := snapshotFiles(t, roots...)
	runner := &plan.FakeRunner{}
	_, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: runner, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"})
	after := snapshotFiles(t, roots...)
	if changed := diffFiles(before, after); len(changed) > 0 {
		t.Errorf("FullApply wrote to disk before the disk enrolment was finalized:\n  %s", strings.Join(changed, "\n  "))
	}
	if len(runner.Calls) > 0 {
		verbs := make([]string, 0, len(runner.Calls))
		for _, c := range runner.Calls {
			verbs = append(verbs, c.Verb)
		}
		t.Errorf("privileged verbs ran before the disk enrolment was finalized: %v", verbs)
	}
	if err == nil {
		t.Fatal("FullApply succeeded although the disk enrolment is not finalized")
	}
	if !strings.Contains(err.Error(), "step storage") || !strings.Contains(err.Error(), wantInErr) {
		t.Fatalf("want a step storage refusal mentioning %q, got: %v", wantInErr, err)
	}
	if _, statErr := os.Stat(stackenvSetupDone()); !os.IsNotExist(statErr) {
		t.Fatal("setup.done must not exist after a refusal")
	}
}

// Mid-enrolment: the disk is re-encrypted but the factory key slot is still there.
func TestFullApplyWritesNothingBeforeStorageFinalize(t *testing.T) {
	d, dir, envPath := fullapplyFixture(t)
	st := finalizedDiskState(time.Now().UTC())
	for _, s := range []string{diskencrypt.StepAddRecovery, diskencrypt.StepTPMBind, diskencrypt.StepRemoveBootstrap, diskencrypt.StepFinalize} {
		delete(st.Steps, s)
	}
	st.BootstrapRemoved = false
	st.SetupDone = false
	setDiskState(t, &st)
	assertRefusedBeforeAnyWrite(t, d, dir, envPath, "not finalized")
}

// The gate does not depend on the draft's acknowledgement flag: answers.yaml or a caller can
// leave it false, and the factory key is just as shared.
func TestFullApplyRefusesWithoutEnrolmentEvenWhenNotAcknowledged(t *testing.T) {
	d, dir, envPath := fullapplyFixture(t)
	d.Storage.DiskEncAck = false
	setDiskState(t, nil)
	assertRefusedBeforeAnyWrite(t, d, dir, envPath, "not finalized")
}

// A state file that cannot be read proves nothing: refuse (it used to be skipped).
func TestFullApplyRefusesWhenEnrolmentStateIsUnreadable(t *testing.T) {
	d, dir, envPath := fullapplyFixture(t)
	path := setDiskState(t, nil)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"steps":{"finalize":{}},"setup_done":true`), 0o600); err != nil {
		t.Fatal(err)
	}
	assertRefusedBeforeAnyWrite(t, d, dir, envPath, "disk enrolment state")
}

// finalize recorded but setup_done (written right after the finalize step) missing.
func TestFullApplyRefusesWhenFinalizeDidNotComplete(t *testing.T) {
	d, dir, envPath := fullapplyFixture(t)
	st := finalizedDiskState(time.Now().UTC())
	st.SetupDone = false
	setDiskState(t, &st)
	assertRefusedBeforeAnyWrite(t, d, dir, envPath, "not finalized")
}

// A record that says re-encryption started and never completed.
func TestFullApplyRefusesWhenReencryptionIncomplete(t *testing.T) {
	d, dir, envPath := fullapplyFixture(t)
	st := finalizedDiskState(time.Now().UTC())
	st.Reencrypt.Completed = false
	st.Reencrypt.VolumeKeySHA256After = ""
	setDiskState(t, &st)
	assertRefusedBeforeAnyWrite(t, d, dir, envPath, "re-encryption")
}

// Forged state: every step is recorded but bootstrap_removed is still false.
func TestFullApplyRefusesWhenBootstrapRemovedNotRecorded(t *testing.T) {
	d, dir, envPath := fullapplyFixture(t)
	st := finalizedDiskState(time.Now().UTC())
	st.BootstrapRemoved = false
	setDiskState(t, &st)
	assertRefusedBeforeAnyWrite(t, d, dir, envPath, "bootstrap")
}

// Live verify is injected via DiskLiveVerify (runs even under the disposable-VM test marker).
func TestFullApplyRefusesWhenLiveDiskVerifyFails(t *testing.T) {
	d, dir, envPath := fullapplyFixture(t)
	st := finalizedDiskState(time.Now().UTC())
	setDiskState(t, &st)
	installRoot := os.Getenv("AMASTAN_INSTALL_ROOT")
	roots := []string{dir, filepath.Dir(envPath), installRoot, stackenv.JWTDir()}
	before := snapshotFiles(t, roots...)
	runner := &plan.FakeRunner{}
	_, err := FullApply(d, plan.Current{}, ApplyConfig{
		Runner:        runner,
		FakeRecord:    true,
		AdminPassword: "CorrectHorseBattery1",
		DiskLiveVerify: func() error {
			return fmt.Errorf("factory bootstrap key still unlocks the LUKS header")
		},
	})
	after := snapshotFiles(t, roots...)
	if changed := diffFiles(before, after); len(changed) > 0 {
		t.Fatalf("FullApply wrote before live disk verify failed:\n  %s", strings.Join(changed, "\n  "))
	}
	if len(runner.Calls) > 0 {
		t.Fatalf("privileged verbs ran before live disk verify: %v", runner.Calls)
	}
	if err == nil {
		t.Fatal("FullApply succeeded although live disk verification failed")
	}
	if !strings.Contains(err.Error(), "step storage") || !strings.Contains(err.Error(), "bootstrap key still unlocks") {
		t.Fatalf("want live verify refusal, got: %v", err)
	}
}

// A record whose volume key fingerprint did not change: the factory volume key is still in use.
func TestFullApplyRefusesWhenVolumeKeyNotRotated(t *testing.T) {
	d, dir, envPath := fullapplyFixture(t)
	st := finalizedDiskState(time.Now().UTC())
	st.Reencrypt.VolumeKeySHA256After = st.Reencrypt.VolumeKeySHA256Before
	setDiskState(t, &st)
	assertRefusedBeforeAnyWrite(t, d, dir, envPath, "volume key")
}

// Positive control (acceptance analogue of "the generated .env mtime is later than
// re-encryption's end"): with the enrolment finalized, Setup writes the secrets, and the .env
// is newer than both the re-encryption record and the finalize step.
func TestFullApplyEnvIsNewerThanReencryptionAndFinalize(t *testing.T) {
	d, _, envPath := fullapplyFixture(t)
	end := time.Now().UTC().Add(-2 * time.Second)
	st := finalizedDiskState(end)
	setDiskState(t, &st)
	if _, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: &plan.FakeRunner{}, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(envPath)
	if err != nil {
		t.Fatalf(".env not written after a finalized enrolment: %v", err)
	}
	loaded, err := diskencrypt.LoadState(os.Getenv("AMASTAN_DISK_ENCRYPT_ROOT"))
	if err != nil {
		t.Fatal(err)
	}
	if !fi.ModTime().After(loaded.Reencrypt.UpdatedAt) || !fi.ModTime().After(loaded.Steps[diskencrypt.StepFinalize].CompletedAt) {
		t.Fatalf(".env mtime %s is not after re-encryption end %s and finalize %s",
			fi.ModTime().UTC(), loaded.Reencrypt.UpdatedAt, loaded.Steps[diskencrypt.StepFinalize].CompletedAt)
	}
}
