package ui

import "testing"

func TestStepFailedAndWaitingMarks(t *testing.T) {
	theme := NewTheme(ColorTrue)
	theme.GlyphUTF8 = true
	failed, fg := stepMark(theme, StepFailed)
	if failed != "✗" {
		t.Fatalf("utf8 failed mark=%q", failed)
	}
	if fg != theme.Red {
		t.Fatalf("failed colour=%v want Red", fg)
	}
	waiting, wfg := stepMark(theme, StepWaiting)
	if waiting != "◌" {
		t.Fatalf("utf8 waiting mark=%q", waiting)
	}
	if wfg != theme.Yellow {
		t.Fatalf("waiting colour=%v want Yellow", wfg)
	}

	theme.GlyphUTF8 = false
	failed, _ = stepMark(theme, StepFailed)
	waiting, _ = stepMark(theme, StepWaiting)
	if failed != "x" || waiting != "~" {
		t.Fatalf("ascii marks failed=%q waiting=%q", failed, waiting)
	}
}
