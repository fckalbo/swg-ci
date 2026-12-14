package ui

import (
	"strings"
	"testing"

	"github.com/mattn/go-runewidth"
)

func TestTruncateLongFrenchStepLabels(t *testing.T) {
	fr, err := LoadCatalog(LangFR)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"step.storage", "step.traffic"} {
		name := fr.T(key)
		label := formatStepLabel("○", name, false)
		if runewidth.StringWidth(label) > StepPanelWidth {
			t.Fatalf("%s label width %d > panel %d: %q", key, runewidth.StringWidth(label), StepPanelWidth, label)
		}
	}
	if got := formatStepLabel("○", fr.T("step.storage"), false); !strings.HasSuffix(got, "…") {
		t.Fatalf("storage should truncate with ellipsis: %q", got)
	}
}

func TestSetupStepsHiding(t *testing.T) {
	steps, pos := SetupStepsHiding(3, map[int]bool{2: true})
	if len(steps) != 15 || pos != 2 || steps[2].Key != "step.agreement" || steps[pos].State != StepCurrent {
		t.Fatalf("len=%d pos=%d key=%q", len(steps), pos, steps[2].Key)
	}
	all, p := SetupStepsHiding(3, nil)
	if len(all) != 16 || p != 3 {
		t.Fatalf("no hiding: len=%d pos=%d", len(all), p)
	}
}
