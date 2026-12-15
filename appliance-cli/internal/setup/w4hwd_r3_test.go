package setup

import (
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
)

// W4-HW-d r3 P3: Setup Storage step must offer a "keep within X%" picker.
func TestStorageFieldsIncludeKeepWithinDiskPercentPicker(t *testing.T) {
	fields := storageFields()
	found := false
	for _, f := range fields {
		if f.labelKey == "field.storage.retention_cap" && f.kind == FieldChoice {
			found = true
			break
		}
	}
	if !found {
		t.Fatal(`storageFields must include FieldChoice "field.storage.retention_cap" (keep within X%)`)
	}
}

func TestKeepWithinPickerCyclesAllowedCaps(t *testing.T) {
	m := newModel(Options{Lang: ui.LangEN, ColorMode: ui.ColorNone}, ui.DefaultCatalog(), GoldenHardware())
	m.view.Step = StepStorage
	// Focus the retention_cap field (after disk list).
	fields := storageFields()
	capIdx := -1
	for i, f := range fields {
		if f.labelKey == "field.storage.retention_cap" {
			capIdx = i
			break
		}
	}
	if capIdx < 0 {
		t.Fatal("retention_cap field missing")
	}
	m.view.Field = capIdx
	m.draft.Storage.RetentionCapPercent = 0
	m.nudgeChoice(1)
	if _, ok := allowedRetentionCap[m.draft.Storage.RetentionCapPercent]; !ok && m.draft.Storage.RetentionCapPercent != 0 {
		t.Fatalf("nudgeChoice left RetentionCapPercent=%d (not allowed)", m.draft.Storage.RetentionCapPercent)
	}
	// Cycle until we hit 20 (or wrap through allowed set including 0).
	seen := map[int]bool{m.draft.Storage.RetentionCapPercent: true}
	for i := 0; i < 8; i++ {
		m.nudgeChoice(1)
		seen[m.draft.Storage.RetentionCapPercent] = true
	}
	if !seen[20] {
		t.Fatalf("keep-within picker must include 20%%; seen=%v", seen)
	}
}

func TestKeepWithinI18nKeysPresent(t *testing.T) {
	for _, lang := range []ui.Lang{ui.LangEN, ui.LangFR} {
		cat, err := ui.LoadCatalog(lang)
		if err != nil {
			t.Fatal(err)
		}
		for _, key := range []string{"field.storage.retention_cap", "storage.retention_cap", "storage.retention_cap_off"} {
			got := cat.T(key)
			if got == key || strings.TrimSpace(got) == "" {
				t.Fatalf("%s missing translation for %s", lang, key)
			}
		}
	}
}
