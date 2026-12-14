package ui

import "github.com/mattn/go-runewidth"

// FooterKeys identifies which hint line to show in the footer.
type FooterKeys string

const (
	FooterSetup   FooterKeys = "footer.keys.setup"
	FooterConsole FooterKeys = "footer.keys.console"
)

// DrawSetupFooter paints the split footer on row MinRows-2.
func DrawSetupFooter(g *Grid, t Theme, cat *Catalog, current, total int, keys FooterKeys) {
	if cat == nil {
		cat = DefaultCatalog()
	}
	row := MinRows - 2
	left := "├" + repeatRune('─', StepPanelWidth)
	g.PutString(row, 0, left, t.Border, t.Background, false)
	g.Set(row, StepPanelWidth+1, '┴', t.Border, t.Background, false)
	right := repeatRune('─', MinCols-StepPanelWidth-3) + "┤"
	g.PutString(row, StepPanelWidth+2, right, t.Border, t.Background, false)

	stepLabel := cat.Tf("footer.step_of", current+1, total)
	g.PutString(row, 2, " "+stepLabel+" ", t.Cyan, t.Background, false)

	hint := cat.T(string(keys))
	if hint != "" {
		hintW := runewidth.StringWidth(hint)
		col := MinCols - 2 - hintW
		if col < StepPanelWidth+2 {
			col = StepPanelWidth + 2
		}
		g.PutString(row, col, hint, t.Muted, t.Background, false)
	}
}

// DrawConsoleFooter paints a simple hint line for console screens.
func DrawConsoleFooter(g *Grid, t Theme, cat *Catalog, keys FooterKeys) {
	if cat == nil {
		cat = DefaultCatalog()
	}
	row := MinRows - 2
	g.PutString(row, 0, "├"+repeatRune('─', MinCols-2)+"┤", t.Border, t.Background, false)
	hint := cat.T(string(keys))
	if hint != "" {
		g.PutString(row, 2, hint, t.Muted, t.Background, false)
	}
}

// DrawSetupNav paints the setup footer with visible Back and Next buttons on the
// right (r1.0.1: the footer only listed keys, and a step that could not continue
// gave no sign of it). canNext false dims Next and says why; first hides Back.
func DrawSetupNav(g *Grid, t Theme, cat *Catalog, current, total int, canNext, first bool) {
	if cat == nil {
		cat = DefaultCatalog()
	}
	DrawSetupFooter(g, t, cat, current, total, "")
	row := MinRows - 2
	// Bracketed, coloured text rather than a background: the Linux console
	// painted a background on the first cell only.
	next := "[ " + cat.T("footer.next") + " ]"
	nextFg, nextBold := t.Green, true
	if !canNext {
		next = "[ " + cat.T("footer.next_blocked") + " ]"
		nextFg, nextBold = t.Red, false
	}
	col := MinCols - 2 - runewidth.StringWidth(next)
	g.PutString(row, col, next, nextFg, t.Background, nextBold)
	if !first {
		back := "[ " + cat.T("footer.back") + " ]"
		bcol := col - 1 - runewidth.StringWidth(back)
		if bcol > StepPanelWidth+2 {
			g.PutString(row, bcol, back, t.White, t.Background, false)
		}
	}
}
