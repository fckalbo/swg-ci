package tasks

import "testing"

func TestProgressPctRequiresTotal(t *testing.T) {
	if got := ProgressPct(Measure{Unit: "bytes", Done: 50, Total: nil}, StateRunning); got != nil {
		t.Fatalf("expected nil pct without total, got %v", got)
	}
	total := float64(100)
	got := ProgressPct(Measure{Unit: "bytes", Done: 100, Total: &total}, StateRunning)
	if got == nil || *got != 99 {
		t.Fatalf("running full measure must cap at 99, got %v", got)
	}
	gotDone := ProgressPct(Measure{Unit: "bytes", Done: 100, Total: &total}, StateDone)
	if gotDone == nil || *gotDone != 100 {
		t.Fatalf("done may show 100, got %v", gotDone)
	}
}

func TestRenderLineFormNeverPrintsUnmeasuredPercent(t *testing.T) {
	rec := Record{
		ID:    "t-1",
		State: StateRunning,
		Steps: []Step{{NameKey: "Encrypting the disk", State: "current"}},
		Measure: &Measure{
			Unit:  "bytes",
			Done:  41.2e9,
			Total: nil,
		},
		StartedAt: mustParseTime("2026-12-11T14:02:10Z"),
	}
	line := RenderLine(rec, "en", false)
	if containsPercent(line) {
		t.Fatalf("unmeasured line must not contain %%: %q", line)
	}
	total := 120.0e9
	rec.Measure.Total = &total
	line2 := RenderLine(rec, "en", false)
	if !containsPercent(line2) {
		t.Fatalf("measured line should contain %%: %q", line2)
	}
	if contains(line2, "100%") || contains(line2, "100 %") {
		t.Fatalf("running must not show 100%%: %q", line2)
	}
}

func containsPercent(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] == '%' {
			return true
		}
	}
	return false
}

func contains(s, sub string) bool {
	return len(sub) == 0 || (len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if s[i:i+len(sub)] == sub {
				return true
			}
		}
		return false
	})())
}
