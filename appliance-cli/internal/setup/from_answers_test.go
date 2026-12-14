package setup

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/answers"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

func TestDraftFromAnswersValidates(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "disposable-vm-test")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	stateRoot := filepath.Join(dir, "state-root")
	t.Setenv("AMASTAN_DISK_ENCRYPT_ROOT", stateRoot)
	st := diskencrypt.State{
		SetupDone: true,
		Steps: map[string]diskencrypt.StepRecord{
			diskencrypt.StepFinalize: {CompletedAt: time.Now().UTC()},
		},
	}
	if err := diskencrypt.SaveState(stateRoot, st); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "answers.yaml")
	ex := answers.ExampleAfterDiskEnrol()
	if err := answers.Save(path, ex); err != nil {
		t.Fatal(err)
	}
	f, _, err := answers.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	d := DraftFromAnswers(f, GoldenHardware())
	if issues := validateAnswersDraft(d, false); len(issues) != 0 {
		t.Fatalf("example should validate: %+v", issues)
	}
}

func TestDraftFromAnswersRejectsAckWithoutEnrolment(t *testing.T) {
	ex := answers.Example()
	ex.Storage.DiskEncAck = true
	d := DraftFromAnswers(ex, GoldenHardware())
	if issues := validateAnswersDraft(d, false); len(issues) == 0 {
		t.Fatal("expected disk_enc error")
	}
}
