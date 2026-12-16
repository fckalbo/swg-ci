package setup

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/plan"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
)

// W4-HW-d r3 added a "keep logs/activity within X% of the disk" picker (RETENTION_DISK_PERCENT).
// Nothing on the appliance enforced it: the only pruning ran in the sidecar container on a Health
// GET and was removed, and the value never reached a container. The follow-up removes the option
// instead of selling a cap that does nothing. Old data is removed by age only.

func TestStorageStepOffersNoDiskPercentCap(t *testing.T) {
	for _, f := range storageFields() {
		if f.labelKey == "field.storage.retention_cap" {
			t.Fatal(`Setup must not offer "keep within X% of the disk": nothing enforces it`)
		}
	}
	m := newModel(Options{Lang: ui.LangEN, ColorMode: ui.ColorNone}, ui.DefaultCatalog(), GoldenHardware())
	m.view.Step = StepStorage
	for i := 0; i < 3; i++ {
		m.view.Field = i
		m.nudgeChoice(1)
	}
	if m.draft.Storage.RetentionCapPercent != 0 {
		t.Fatalf("a Storage key set RetentionCapPercent=%d", m.draft.Storage.RetentionCapPercent)
	}
}

func TestStorageScreenSaysRemovedByAgeNotDiskSize(t *testing.T) {
	for _, lang := range []ui.Lang{ui.LangEN, ui.LangFR} {
		cat, err := ui.LoadCatalog(lang)
		if err != nil {
			t.Fatal(err)
		}
		got := cat.T("storage.retention_by_age")
		if got == "storage.retention_by_age" || strings.TrimSpace(got) == "" {
			t.Fatalf("%s: storage.retention_by_age missing", lang)
		}
		for _, key := range []string{"field.storage.retention_cap", "storage.retention_cap", "storage.retention_cap_off"} {
			if v := cat.T(key); v != key {
				t.Fatalf("%s: %s still translated (%q): the option is gone", lang, key, v)
			}
		}
	}
	d := GoldenDraft(GoldenHardware())
	d.Storage.RetentionCapPercent = 20
	screen := renderStorage(ui.NewTheme(ui.ColorNone), ui.DefaultCatalog(), d, ViewState{Step: StepStorage})
	if !strings.Contains(screen, "Old data is removed by age, not by disk size.") {
		t.Fatalf("storage screen lacks the by-age line:\n%s", screen)
	}
	if strings.Contains(strings.ToLower(screen), "keep within") || strings.Contains(screen, "of the disk") {
		t.Fatalf("storage screen still offers a disk-percent cap:\n%s", screen)
	}
}

func TestAnswersDiskPercentCapIsRefused(t *testing.T) {
	s := StorageDraft{
		DataDisk: "/dev/sdb", RetentionDays: 90, RetentionCapPercent: 20,
		BackupType: "local", BackupPath: "/var/lib/amastan/backup", Schedule: "0 2 * * *", Keep: 14,
	}
	found := false
	for _, iss := range validateStorage(s, PackCommunityStandard) {
		if iss.Field == "retention_cap" && iss.Level == "error" && strings.Contains(iss.Message, "by age only") {
			found = true
		}
	}
	if !found {
		t.Fatal("answers.yaml retention_disk_percent must be refused with a by-age reason")
	}
	s.RetentionCapPercent = 0
	for _, iss := range validateStorage(s, PackCommunityStandard) {
		if iss.Field == "retention_cap" {
			t.Fatalf("no cap asked, yet: %+v", iss)
		}
	}
}

func TestApplyNeverWritesDiskPercentCap(t *testing.T) {
	d, dir, _ := fullapplyFixture(t)
	d.Storage.RetentionCapPercent = 20
	runner := &plan.FakeRunner{}
	if _, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: runner, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"}); err != nil {
		t.Fatal(err)
	}
	for _, c := range runner.Calls {
		if strings.Contains(strings.Join(c.Args, " "), "RETENTION_DISK_PERCENT") {
			t.Fatalf("apply wrote a disk-percent cap nothing enforces: %s %v", c.Verb, c.Args)
		}
	}
	if b, err := os.ReadFile(filepath.Join(dir, "runtime.env")); err == nil && strings.Contains(string(b), "RETENTION_DISK_PERCENT") {
		t.Fatalf("runtime.env carries RETENTION_DISK_PERCENT:\n%s", b)
	}
}

func TestSavedDraftDropsDiskPercentCap(t *testing.T) {
	path := filepath.Join(t.TempDir(), "draft.json")
	body := fmt.Sprintf(`{"version":%d,"step":%d,"storage":{"data_disk":"/dev/sdb","retention_days":90,"retention_disk_percent":20}}`,
		savedDraftVersion, StepStorage)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	s, ok := LoadDraft(path)
	if !ok {
		t.Fatal("LoadDraft failed")
	}
	d, _ := restoreDraft(GoldenDraft(GoldenHardware()), s)
	if d.Storage.RetentionCapPercent != 0 {
		t.Fatalf("an old draft restored RetentionCapPercent=%d (Setup can no longer clear it)", d.Storage.RetentionCapPercent)
	}
}
