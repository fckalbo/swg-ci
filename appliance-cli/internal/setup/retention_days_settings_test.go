package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/answers"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/plan"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
)

// Setup used to accept retention_days and write RETENTION_DAYS to runtime.env, but no
// container reads RETENTION_DAYS. Age retention is controlled in Admin UI › Settings ›
// Retention (traffic janitor TRAFFIC_RETENTION_DAYS, Mongo TTLs, MinIO evidence days).
// Setup no longer offers or writes it; answers.yaml retention_days is refused with that pointer.

func baseStorage() StorageDraft {
	return StorageDraft{
		DataDisk: "/dev/sdb", BackupType: "local", BackupPath: "/var/lib/amastan/backup",
		Schedule: "0 2 * * *", Keep: 14,
	}
}

func TestAnswersRetentionDaysRefusedPointsToSettings(t *testing.T) {
	for _, days := range []int{30, 90, 180, 365} {
		s := baseStorage()
		s.RetentionDays = days
		found := false
		for _, iss := range validateStorage(s, PackCommunityStandard) {
			if iss.Field == "retention" && iss.Level == "error" && strings.Contains(iss.Message, "Settings › Retention") {
				found = true
			}
		}
		if !found {
			t.Fatalf("retention_days=%d must be refused with a pointer to Admin UI › Settings › Retention", days)
		}
	}
}

func TestStorageValidWithoutRetentionDays(t *testing.T) {
	for _, iss := range validateStorage(baseStorage(), PackCommunityStandard) {
		if iss.Field == "retention" {
			t.Fatalf("no retention_days given, yet: %+v", iss)
		}
	}
}

func TestDefaultsCarryNoRetentionDays(t *testing.T) {
	if n := answers.Example().Storage.RetentionDays; n != 0 {
		t.Fatalf("answers example still offers retention_days=%d", n)
	}
	if n := FreshDraft(GoldenHardware(), ui.LangEN).Storage.RetentionDays; n != 0 {
		t.Fatalf("live default draft still carries retention_days=%d", n)
	}
}

func TestApplyNeverWritesRetentionDays(t *testing.T) {
	d, dir, _ := fullapplyFixture(t)
	d.Storage.RetentionDays = 90
	runner := &plan.FakeRunner{}
	if _, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: runner, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"}); err != nil {
		t.Fatal(err)
	}
	for _, c := range runner.Calls {
		if strings.Contains(strings.Join(c.Args, " "), "RETENTION_DAYS=") {
			t.Fatalf("apply wrote RETENTION_DAYS, which nothing reads: %s %v", c.Verb, c.Args)
		}
	}
	if b, err := os.ReadFile(filepath.Join(dir, "runtime.env")); err == nil && strings.Contains(string(b), "RETENTION_DAYS=") {
		t.Fatalf("runtime.env carries RETENTION_DAYS:\n%s", b)
	}
}

func TestSavedDraftDropsRetentionDays(t *testing.T) {
	d := FreshDraft(GoldenHardware(), ui.LangEN)
	d.Storage.RetentionDays = 90
	if toSaved(d, StepStorage).Storage.RetentionDays != 0 {
		t.Fatal("resume draft must not save retention_days")
	}
}

func TestStorageSubtitleSaysWhereRetentionLives(t *testing.T) {
	for _, lang := range []ui.Lang{ui.LangEN, ui.LangFR} {
		cat, err := ui.LoadCatalog(lang)
		if err != nil {
			t.Fatal(err)
		}
		sub := cat.T("storage.subtitle")
		if strings.Contains(strings.ToLower(sub), "log retention") || strings.Contains(sub, "rétention") {
			t.Fatalf("%s storage subtitle still sells retention in Setup: %q", lang, sub)
		}
		if !strings.Contains(sub, "Admin UI ›") {
			t.Fatalf("%s storage subtitle must point to Admin UI settings: %q", lang, sub)
		}
	}
}
