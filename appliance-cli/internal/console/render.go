package console

import (
	"fmt"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/selftest"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/sessionlock"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/status"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"
)

// ViewState drives highlighting and which page is shown.
type ViewState struct {
	Page      PageKind
	Selected  int // menu number 1–12, 0 = none
	Lock      sessionlock.DisplaySnapshot
	UnlockMsg string
	Secret    string // masked in render; never logged by tests
	SelfTest  SelfTestView
	AdminName AdminNameView
	Support   SupportView
	Guard     GuardView
}

// SelfTestView is the state of the "Run self-test" page.
type SelfTestView struct {
	Running bool
	Report  *selftest.Report
	SaveErr string // report ran but last.json could not be written
	Scroll  int    // first table line shown
}

const (
	logoCol       = 3
	textCol       = 27
	labelWidth    = 12
	valueCol      = textCol + labelWidth
	menuDivider   = 13 // below 12-row logo (rows 1–12)
	menuStartRow  = 14
	footerDivider = 20
	footerTextRow = 21
)

// RenderScreen paints the console at 80×24 (golden tests and Bubble Tea).
func RenderScreen(t ui.Theme, cat *ui.Catalog, ctx DisplayContext, vs ViewState) string {
	switch vs.Page {
	case PageStatusDetail:
		return renderStatusDetail(t, cat, ctx, vs)
	case PageSelfTest:
		return renderSelfTest(t, cat, vs.SelfTest)
	case PageAdminName:
		return renderAdminName(t, cat, ctx, vs)
	case PageSupport:
		return renderSupport(t, cat, ctx, vs)
	case PageGuard:
		return renderGuard(t, cat, vs)
	case PageUnlockPassword:
		return renderUnlockPrompt(t, cat, "console.unlock.password_title", "console.unlock.password_hint", vs.Secret, vs.UnlockMsg)
	case PageUnlockRecovery:
		return renderUnlockPrompt(t, cat, "console.unlock.recovery_title", "console.unlock.recovery_hint", vs.Secret, vs.UnlockMsg)
	default:
		return renderHome(t, cat, ctx, vs)
	}
}

func renderHome(t ui.Theme, cat *ui.Catalog, ctx DisplayContext, vs ViewState) string {
	if cat == nil {
		cat = ui.DefaultCatalog()
	}
	g := ui.NewGrid(t)
	ui.DrawConsoleFrame(g, t, cat.T("frame.console_title"))

	if ctx.Hostname != "" {
		host := " " + clipConsole(ctx.Hostname, frameInnerWidth()-1)
		g.PutString(0, ui.MinCols-1-runewidth.StringWidth(host), host, t.Muted, t.Background, false)
	}

	const logoRow = 1
	ui.RenderLogo(g, t, logoRow, logoCol)
	putFramed(g, t, logoRow, textCol, cat.T("brand.name"), t.White, t.Background, true)
	putFramed(g, t, logoRow+1, textCol, cat.T("brand.tagline"), t.Cyan, t.Background, false)
	ver := versionLine(cat, ctx.Report.Version)
	verCol := ui.MinCols - 2 - runewidth.StringWidth(ver) - 1
	putFramed(g, t, logoRow+1, verCol, ver, t.Dim, t.Background, false)

	putLabelValue(g, t, logoRow+2, cat.T("console.field.pack"), ctx.PackSummary, false)
	putLabelValue(g, t, logoRow+3, cat.T("console.field.seats"), seatsLabel(cat, ctx), false)
	putLabelValue(g, t, logoRow+4, cat.T("console.field.admin_ui"), adminUILabel(cat, ctx), true)
	putLabelValue(g, t, logoRow+5, cat.T("console.field.mgmt"), managementIPLine(cat, ctx.Report.ManagementIP), false)
	putLabelValue(g, t, logoRow+6, cat.T("console.field.data"), dataIPLine(cat, ctx.Report.DataIP), false)

	var healthFG lipgloss.Color
	var healthText string
	if ctx.StatusUnavailable {
		healthText = cat.T("console.status.unavailable")
		healthFG = t.Yellow
		putLabeledColored(g, t, logoRow+7, cat.T("console.field.health"), "○ "+healthText, healthFG, false)
	} else {
		dot, health, fgKind := healthSummary(cat, ctx.Report.Services)
		if ctx.Stale {
			health = health + " " + cat.T("console.status.stale")
		}
		healthFG = t.Green
		switch fgKind {
		case 1:
			healthFG = t.Yellow
		case 2:
			healthFG = t.Red
		}
		putLabeledColored(g, t, logoRow+7, cat.T("console.field.health"), dot+" "+health, healthFG, true)
	}

	putLabeledColored(g, t, logoRow+8, cat.T("console.field.selftest"), selfTestLine(cat, ctx.Report.SelfTest), t.Yellow, false)
	putLabelValue(g, t, logoRow+9, cat.T("console.field.uptime"), resourcesLine(cat, ctx.Report.Resources), false)

	drawHRule(g, t, menuDivider, cat.T("console.menu_heading"))
	drawMenu(g, t, cat, vs.Selected)

	drawHRule(g, t, footerDivider, "")
	writeLockFooter(g, t, cat, vs.Lock, vs.UnlockMsg, footerTextRow)
	return g.Render(t)
}

func writeLockFooter(g *ui.Grid, t ui.Theme, cat *ui.Catalog, snap sessionlock.DisplaySnapshot, flash string, startRow int) {
	if snap.Locked {
		line1 := cat.T("console.locked.line1")
		if snap.LockoutRemaining > 0 {
			mins := int(snap.LockoutRemaining.Minutes())
			secs := int(snap.LockoutRemaining.Seconds()) % 60
			line1 = clipConsole(fmtLockout(cat, mins, secs), frameInnerWidth()-6)
		}
		putFramed(g, t, startRow, 3, "■ "+line1, t.Muted, t.Background, false)
		putFramed(g, t, startRow+1, 3, cat.T("console.locked.line2"), t.Muted, t.Background, false)
	} else {
		putFramed(g, t, startRow, 3, "■ "+cat.T("console.unlocked.line1"), t.Green, t.Background, false)
		putFramed(g, t, startRow+1, 3, cat.T("console.unlocked.line2"), t.Muted, t.Background, false)
	}
	if flash != "" {
		putFramed(g, t, startRow+2, 3, clipConsole(flash, frameInnerWidth()-6), t.Yellow, t.Background, false)
	}
}

func fmtLockout(cat *ui.Catalog, mins, secs int) string {
	return fmt.Sprintf(cat.T("console.lockout"), mins, secs)
}

func putLabelValue(g *ui.Grid, t ui.Theme, row int, label, value string, bold bool) {
	putFramed(g, t, row, textCol, clipLabel(label, labelWidth), t.Muted, t.Background, false)
	fg := t.Text
	if bold {
		fg = t.White
	}
	putFramed(g, t, row, valueCol, value, fg, t.Background, bold)
}

func putLabeledColored(g *ui.Grid, t ui.Theme, row int, label, value string, valueFG lipgloss.Color, valueBold bool) {
	putFramed(g, t, row, textCol, clipLabel(label, labelWidth), t.Muted, t.Background, false)
	putFramed(g, t, row, valueCol, value, valueFG, t.Background, valueBold)
}

func renderStatusDetail(t ui.Theme, cat *ui.Catalog, ctx DisplayContext, vs ViewState) string {
	if cat == nil {
		cat = ui.DefaultCatalog()
	}
	g := ui.NewGrid(t)
	title := clipConsole(cat.T("frame.console_title")+cat.T("console.status_title_suffix"), frameInnerWidth()-2)
	ui.DrawConsoleFrame(g, t, title)

	body := status.Human(ctx.Report)
	lines := strings.Split(strings.TrimRight(body, "\n"), "\n")
	row := 2
	for _, line := range lines {
		if row > ui.MinRows-4 {
			putFramed(g, t, row, 3, "…", t.Muted, t.Background, false)
			break
		}
		putFramed(g, t, row, 3, line, t.Text, t.Background, false)
		row++
	}

	drawHRule(g, t, footerDivider, "")
	putFramed(g, t, footerTextRow, 3, cat.T("console.readonly.hint"), t.Muted, t.Background, false)
	putFramed(g, t, footerTextRow+1, 3, cat.T("console.keys.back"), t.Dim, t.Background, false)
	return g.Render(t)
}

// selfTestPageRows is how many report lines fit between the summary and the footer.
const selfTestPageRows = footerDivider - 5

func renderSelfTest(t ui.Theme, cat *ui.Catalog, st SelfTestView) string {
	if cat == nil {
		cat = ui.DefaultCatalog()
	}
	g := ui.NewGrid(t)
	title := clipConsole(cat.T("frame.console_title")+cat.T("console.selftest_title_suffix"), frameInnerWidth()-2)
	ui.DrawConsoleFrame(g, t, title)
	switch {
	case st.Running:
		putFramed(g, t, 3, 3, cat.T("console.selftest.running"), t.Yellow, t.Background, false)
	case st.Report == nil:
		putFramed(g, t, 3, 3, cat.T("console.selftest.missing"), t.Muted, t.Background, false)
	default:
		rep := *st.Report
		fg := t.Green
		switch {
		case rep.Summary[selftest.Fail] > 0:
			fg = t.Red
		case rep.Summary[selftest.Warn] > 0:
			fg = t.Yellow
		}
		putFramed(g, t, 2, 3, selftest.SummaryLine(rep.Summary)+" · "+rep.StartedAt.UTC().Format("2006-01-02 15:04"), fg, t.Background, true)
		if st.SaveErr != "" {
			putFramed(g, t, 3, 3, cat.T("console.selftest.not_saved")+" "+st.SaveErr, t.Yellow, t.Background, false)
		}
		lines := selfTestLines(rep)
		for i := 0; i < selfTestPageRows && st.Scroll+i < len(lines); i++ {
			line := lines[st.Scroll+i]
			fgLine := t.Text
			switch {
			case strings.HasPrefix(line, "FAIL"):
				fgLine = t.Red
			case strings.HasPrefix(line, "WARN"):
				fgLine = t.Yellow
			}
			putFramed(g, t, 4+i, 3, line, fgLine, t.Background, false)
		}
		if len(lines) > selfTestPageRows {
			more := fmt.Sprintf("%d–%d / %d", st.Scroll+1, min(st.Scroll+selfTestPageRows, len(lines)), len(lines))
			putFramed(g, t, footerDivider-1, frameInnerWidth()-runewidth.StringWidth(more), more, t.Dim, t.Background, false)
		}
	}
	drawHRule(g, t, footerDivider, "")
	putFramed(g, t, footerTextRow, 3, cat.T("console.selftest.keys"), t.Dim, t.Background, false)
	putFramed(g, t, footerTextRow+1, 3, cat.T("console.keys.back"), t.Dim, t.Background, false)
	return g.Render(t)
}

// selfTestLines is the `amastan selftest` table without its trailing summary,
// wrapped to the console width so no detail or fix hint is cut off.
func selfTestLines(rep selftest.Report) []string {
	body := strings.TrimRight(selftest.Table(rep), "\n")
	width := frameInnerWidth() - 3
	var out []string
	for _, line := range strings.Split(body, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if strings.HasPrefix(line, selftest.SummaryLine(rep.Summary)) {
			continue
		}
		out = append(out, wrapConsole(line, width, "              ")...)
	}
	return out
}

// wrapConsole splits s into lines of at most width cells, continuing with indent.
func wrapConsole(s string, width int, indent string) []string {
	var out []string
	for runewidth.StringWidth(s) > width {
		cut := 0
		w := 0
		lastSpace := -1
		for i, r := range s {
			rw := runewidth.RuneWidth(r)
			if w+rw > width {
				break
			}
			if r == ' ' {
				lastSpace = i
			}
			w += rw
			cut = i + len(string(r))
		}
		if lastSpace > len(indent) {
			cut = lastSpace
		}
		out = append(out, strings.TrimRight(s[:cut], " "))
		s = indent + strings.TrimLeft(s[cut:], " ")
	}
	return append(out, s)
}

func drawMenu(g *ui.Grid, t ui.Theme, cat *ui.Catalog, selected int) {
	items := Menu()
	for i, item := range items {
		col := 0
		rowOffset := i
		if i >= 6 {
			col = 1
			rowOffset = i - 6
		}
		row := menuStartRow + rowOffset
		cx := 3 + col*39
		label := cat.T(item.LabelKey)
		slug := ""
		if item.SlugKey != "" {
			slug = cat.T(item.SlugKey)
		}
		if selected == item.Number {
			g.FillRect(row, cx-1, min(38, frameInnerWidth()-cx+2), t.Selection)
		}
		putFramed(g, t, row, cx, pad2(item.Number), t.Cyan, t.Background, true)
		fgLabel := t.Text
		if selected == item.Number {
			fgLabel = t.White
		}
		putFramed(g, t, row, cx+4, clipConsole(label, 18), fgLabel, t.Background, selected == item.Number)
		putFramed(g, t, row, cx+24, clipConsole(slug, 10), t.Dim, t.Background, false)
	}
}

func drawHRule(g *ui.Grid, t ui.Theme, row int, label string) {
	g.Set(row, 0, '├', t.Border, t.Background, false)
	g.Set(row, ui.MinCols-1, '┤', t.Border, t.Background, false)
	for col := 1; col < ui.MinCols-1; col++ {
		g.Set(row, col, '─', t.Border, t.Background, false)
	}
	if label != "" {
		putFramed(g, t, row, 2, " "+clipConsole(label, frameInnerWidth()-4)+" ", t.Muted, t.Background, false)
	}
}

func menuLabel(cat *ui.Catalog, number int) string {
	for _, item := range Menu() {
		if item.Number == number {
			return cat.T(item.LabelKey)
		}
	}
	return ""
}

func frameInnerWidth() int {
	return contentMaxCol
}

func putFramed(g *ui.Grid, t ui.Theme, row, col int, s string, fg, bg lipgloss.Color, bold bool) {
	if col < 1 {
		col = 1
	}
	max := frameInnerWidth() - col + 1
	g.PutString(row, col, clipConsole(s, max), fg, bg, bold)
}

func clipLabel(s string, width int) string {
	if width <= 0 {
		return ""
	}
	if runewidth.StringWidth(s) <= width {
		return s
	}
	return clipConsole(s, width)
}

func pad2(n int) string {
	if n < 10 {
		return " " + itoa(n)
	}
	return itoa(n)
}

func itoa(n int) string {
	const digits = "0123456789"
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = digits[n%10]
		n /= 10
	}
	return string(b[i:])
}

func clipConsole(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if runewidth.StringWidth(s) <= max {
		return s
	}
	var b strings.Builder
	width := 0
	for _, r := range s {
		w := runewidth.RuneWidth(r)
		if width+w > max-1 {
			break
		}
		b.WriteRune(r)
		width += w
	}
	return b.String() + "…"
}

func seatsLabel(cat *ui.Catalog, ctx DisplayContext) string {
	if ctx.Seats != "" {
		return ctx.Seats
	}
	if cat == nil {
		cat = ui.DefaultCatalog()
	}
	return cat.T("console.value.unavailable")
}

func adminUILabel(cat *ui.Catalog, ctx DisplayContext) string {
	if ctx.AdminUIURL != "" {
		return ctx.AdminUIURL
	}
	if cat == nil {
		cat = ui.DefaultCatalog()
	}
	return cat.T("console.value.unavailable")
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
