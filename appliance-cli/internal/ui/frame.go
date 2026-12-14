package ui

import "unicode/utf8"

// FrameTitleSetup and FrameTitleConsole are default frame titles (use i18n in widgets).
const (
	StepPanelWidth = 22
	ContentX       = StepPanelWidth + 3
)

// DrawFrame paints the outer border and optional centred title on row 0.
func DrawFrame(g *Grid, t Theme, title string) {
	top := "╭" + repeatRune('─', MinCols-2) + "╮"
	g.PutString(0, 0, top, t.Border, t.Background, false)
	if title != "" {
		pad := (MinCols - utf8.RuneCountInString(title)) / 2
		if pad > 1 {
			g.PutString(0, pad, title, t.Cyan, t.Background, true)
		}
	}
	for row := 1; row < MinRows-1; row++ {
		g.Set(row, 0, '│', t.Border, t.Background, false)
		g.Set(row, MinCols-1, '│', t.Border, t.Background, false)
		g.Set(row, StepPanelWidth+1, '│', t.Border, t.Background, false)
		for col := 1; col <= StepPanelWidth; col++ {
			g.Set(row, col, ' ', t.Text, t.Panel, false)
		}
	}
	g.Set(0, StepPanelWidth+1, '┬', t.Border, t.Background, false)
	bottom := "╰" + repeatRune('─', MinCols-2) + "╯"
	g.PutString(MinRows-1, 0, bottom, t.Border, t.Background, false)
}

// DrawConsoleFrame paints a full-width frame without a step panel.
func DrawConsoleFrame(g *Grid, t Theme, title string) {
	top := "╭" + repeatRune('─', MinCols-2) + "╮"
	g.PutString(0, 0, top, t.Border, t.Background, false)
	if title != "" {
		pad := (MinCols - utf8.RuneCountInString(title)) / 2
		if pad > 1 {
			g.PutString(0, pad, title, t.Cyan, t.Background, true)
		}
	}
	for row := 1; row < MinRows-1; row++ {
		g.Set(row, 0, '│', t.Border, t.Background, false)
		g.Set(row, MinCols-1, '│', t.Border, t.Background, false)
	}
	bottom := "╰" + repeatRune('─', MinCols-2) + "╯"
	g.PutString(MinRows-1, 0, bottom, t.Border, t.Background, false)
}

func repeatRune(r rune, n int) string {
	if n <= 0 {
		return ""
	}
	b := make([]rune, n)
	for i := range b {
		b[i] = r
	}
	return string(b)
}
