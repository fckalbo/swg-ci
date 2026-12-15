package ui

import (
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"
)

// StepState is the progress marker for one setup step.
type StepState int

const (
	StepPending StepState = iota
	StepCurrent
	StepDone
	StepSkipped
	StepFailed
	StepWaiting
)

// Step describes one setup wizard step for the left panel.
type Step struct {
	Key      string // i18n key under step.*
	Optional bool
	State    StepState
}

// DrawStepList paints the step list into the left panel (setup frame).
func DrawStepList(g *Grid, t Theme, cat *Catalog, steps []Step, current int) {
	if cat == nil {
		cat = DefaultCatalog()
	}
	g.PutString(1, 2, cat.T("step.list_heading"), t.Muted, t.Panel, true)
	for i, step := range steps {
		row := 2 + i
		if row >= MinRows-2 {
			break
		}
		name := cat.T(step.Key)
		mark, markFG := stepMark(t, step.State)
		label := formatStepLabel(mark, name, step.Optional)
		if step.State == StepCurrent {
			for col := 1; col <= StepPanelWidth; col++ {
				g.Set(row, col, ' ', t.White, t.Selection, false)
			}
			g.PutString(row, 1, label, t.White, t.Selection, true)
			g.PutString(row, 2, mark, t.Cyan, t.Selection, true)
		} else {
			fg := t.Text
			if step.State == StepPending {
				fg = t.Muted
			}
			g.PutString(row, 1, label, fg, t.Panel, false)
			g.PutString(row, 2, mark, markFG, t.Panel, false)
		}
		if step.Optional {
			g.PutString(row, StepPanelWidth-3, cat.T("step.optional_tag"), t.Dim, t.Panel, false)
		}
		_ = current
	}
}

// formatStepLabel builds " {mark} {name}" clipped to the panel interior width.
func formatStepLabel(mark, name string, optional bool) string {
	prefix := " " + mark + " "
	maxRow := StepPanelWidth
	if optional {
		// Leave columns 19–21 for the "opt" tag (panel columns 1–22).
		maxRow = StepPanelWidth - 4
	}
	maxLabel := maxRow // display width budget for the whole label in columns 1..maxRow
	prefixW := runewidth.StringWidth(prefix)
	name = truncateString(name, maxLabel-prefixW)
	return prefix + name
}

func truncateString(s string, maxW int) string {
	if maxW < 1 {
		return ""
	}
	if runewidth.StringWidth(s) <= maxW {
		return s
	}
	const ell = "…"
	ellW := runewidth.StringWidth(ell)
	if maxW <= ellW {
		return ell
	}
	var b strings.Builder
	w := 0
	limit := maxW - ellW
	for _, r := range s {
		rw := runewidth.RuneWidth(r)
		if rw < 1 {
			continue
		}
		if w+rw > limit {
			break
		}
		b.WriteRune(r)
		w += rw
	}
	b.WriteString(ell)
	return b.String()
}

func stepMark(t Theme, st StepState) (string, lipgloss.Color) {
	if !t.GlyphUTF8 {
		switch st {
		case StepSkipped:
			return ">", t.Yellow
		case StepDone:
			return "+", t.Green
		case StepCurrent:
			return "*", t.Cyan
		case StepFailed:
			return "x", t.Red
		case StepWaiting:
			return "~", t.Yellow
		default:
			return "o", t.Dim
		}
	}
	switch st {
	case StepSkipped:
		return "↷", t.Yellow
	case StepDone:
		return "✓", t.Green
	case StepCurrent:
		return "●", t.Cyan
	case StepFailed:
		return "✗", t.Red
	case StepWaiting:
		return "◌", t.Yellow
	default:
		return "○", t.Dim
	}
}

// SetupSteps returns the canonical 16 setup steps (names via i18n keys).
func SetupSteps(current int, skipped map[int]bool) []Step {
	keys := []struct {
		key      string
		optional bool
	}{
		{"step.welcome", false},
		{"step.language", false},
		{"step.pack", false},
		{"step.agreement", false},
		{"step.licence", false},
		{"step.network", false},
		{"step.name_time", false},
		{"step.accounts", false},
		{"step.certificates", false},
		{"step.storage", false},
		{"step.directory", true},
		{"step.alerts", true},
		{"step.traffic", false},
		{"step.review", false},
		{"step.selftest", false},
		{"step.done", false},
	}
	out := make([]Step, len(keys))
	for i, k := range keys {
		st := StepPending
		if i < current {
			if skipped != nil && skipped[i] {
				st = StepSkipped
			} else {
				st = StepDone
			}
		} else if i == current {
			st = StepCurrent
		}
		out[i] = Step{Key: k.key, Optional: k.optional, State: st}
	}
	return out
}

// SetupStepsHiding is SetupSteps without the hidden step indexes (e.g. Pack on
// an image with a preset edition). pos is current's place in the returned list,
// for the "Step N of M" footer.
func SetupStepsHiding(current int, hidden map[int]bool) (steps []Step, pos int) {
	all := SetupSteps(current, nil)
	pos = current
	for i, s := range all {
		if hidden[i] {
			if i < current {
				pos--
			}
			continue
		}
		steps = append(steps, s)
	}
	return steps, pos
}
