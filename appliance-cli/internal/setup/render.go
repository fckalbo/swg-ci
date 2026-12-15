package setup

import (
	"fmt"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"
)

const (
	contentX     = ui.ContentX
	contentWidth = ui.MinCols - ui.ContentX - 2
)

// Render paints setup step vs at 80×24 (golden tests and Bubble Tea View).
func Render(t ui.Theme, cat *ui.Catalog, hw Hardware, d Draft, vs ViewState) string {
	if cat == nil {
		cat = ui.DefaultCatalog()
	}
	switch vs.Step {
	case StepWelcome:
		return renderWelcome(t, cat, hw, d, vs)
	case StepLanguage:
		return renderLanguage(t, cat, d, vs)
	case StepPack:
		return renderPack(t, cat, hw, d, vs)
	case StepAgreement:
		return renderAgreement(t, cat, d, vs)
	case StepLicence:
		return renderLicence(t, cat, d, vs)
	case StepNetwork:
		return renderNetwork(t, cat, d, vs)
	case StepNameTime:
		return renderNameTime(t, cat, d, vs)
	case StepAccounts:
		return renderAccounts(t, cat, d, vs)
	case StepCertificates:
		return renderCertificates(t, cat, d, vs)
	case StepStorage:
		return renderStorage(t, cat, d, vs)
	case StepDirectory:
		return renderDirectory(t, cat, d, vs)
	case StepAlerts:
		return renderAlerts(t, cat, d, vs)
	case StepTraffic:
		return renderTraffic(t, cat, d, vs)
	case StepReview:
		return renderReview(t, cat, d, vs)
	case StepDone:
		return renderDone(t, cat, d, vs)
	default:
		return renderWelcome(t, cat, hw, d, ViewState{Step: StepWelcome})
	}
}

func drawChrome(g *ui.Grid, t ui.Theme, cat *ui.Catalog, step int, d Draft) {
	ui.DrawFrame(g, t, cat.T("frame.setup_title"))
	var hidden map[int]bool
	if d.Edition != "" {
		hidden = map[int]bool{StepPack: true} // the image's edition decides the pack
	}
	steps, pos := ui.SetupStepsHiding(step, hidden)
	ui.DrawStepList(g, t, cat, steps, pos)
	canNext := step == StepWelcome || CanAdvance(step, d)
	ui.DrawSetupNav(g, t, cat, pos, len(steps), canNext, step == StepWelcome)
}

func putTitle(g *ui.Grid, t ui.Theme, cat *ui.Catalog, row int, titleKey, subKey string) {
	g.PutString(row, contentX, clipLine(cat.T(titleKey), contentWidth), t.Cyan, t.Background, true)
	if subKey != "" {
		for i, line := range wrapBlurb(cat.T(subKey), contentWidth) {
			if i > 1 {
				break
			}
			g.PutString(row+1+i, contentX, line, t.Muted, t.Background, false)
		}
	}
}

func renderWelcome(t ui.Theme, cat *ui.Catalog, hw Hardware, d Draft, _ ViewState) string {
	g := ui.NewGrid(t)
	drawChrome(g, t, cat, StepWelcome, d)

	const logoRow = 3
	textCol := contentX + 10
	if t.GlyphUTF8 {
		textCol = contentX + 22 + 3
	}
	ui.RenderLogo(g, t, logoRow, contentX)
	tagCol := textCol
	if t.GlyphUTF8 {
		g.PutString(logoRow, textCol, cat.T("brand.name"), t.White, t.Background, true)
	} else {
		tagCol = contentX + 2
	}
	g.PutString(logoRow+1, tagCol, cat.T("brand.tagline"), t.Cyan, t.Background, false)

	// Preflight (AVX/TPM/balloon/hypervisor) under the logo so every plain line fits.
	// When preflight is empty, hardware stays on the historic row 14 (golden screens).
	pfEnd := paintPreflightPlain(g, t, 6, 13, d)
	hwStart := 14
	if pfEnd > hwStart {
		hwStart = pfEnd
	}
	hwEnd := hwStart
	for i, line := range wrapBlurb(formatHardwareLine(cat, hw), contentWidth) {
		if i > 1 {
			break
		}
		row := hwStart + i
		hwEnd = row
		g.PutString(row, contentX, line, t.Muted, t.Background, false)
	}

	if d.Edition != "" {
		// Edition image: no Pack screen, so its fit verdict is shown here.
		p, _ := PackByID(d.Pack)
		fit := AssessFit(hw, p)
		// The edition the customer bought, not the internal pack and layout names
		// (r1.0.1 read "Community Standard · Lite layout" on Community).
		g.PutString(hwEnd+1, contentX, clipLine(cat.Tf("welcome.edition_line", editionDisplayName(string(d.Edition)), p.SeatsLabel), contentWidth), t.Muted, t.Background, false)
		if key := fitNoteKey(fit, p.ID); key != "" && cat.T(key) != "" {
			fg := t.Yellow
			if fit == FitFail {
				fg = t.Red
			}
			g.PutString(hwEnd+2, contentX, clipLine(cat.T(key), contentWidth), fg, t.Background, false)
		}
	} else if BelowLiteRAMMinimum(hw) {
		lite, _ := PackByID(PackCommunityLite)
		g.PutString(hwEnd+1, contentX, cat.T("welcome.below_minimum_line1"), t.Red, t.Background, false)
		g.PutString(hwEnd+2, contentX, cat.Tf("welcome.below_minimum_line2", lite.MinRAMGiB), t.Red, t.Background, false)
	} else {
		suffix := clipLine(WelcomeLayoutSuffix(cat, hw), contentWidth)
		g.PutString(hwEnd+1, contentX, suffix, t.Muted, t.Background, false)
	}

	g.PutString(hwEnd+3, contentX, cat.T("welcome.hint"), t.Dim, t.Background, false)
	return g.Render(t)
}

// paintPreflightPlain draws FormatPreflightPlain (+ AI-off message) up to rowMax.
func paintPreflightPlain(g *ui.Grid, t ui.Theme, row, rowMax int, d Draft) int {
	if len(d.Preflight.Issues) == 0 && !d.Preflight.AIBlocked {
		return row
	}
	for _, line := range FormatPreflightPlain(d.Preflight) {
		if row >= rowMax {
			break
		}
		fg := t.Muted
		low := strings.ToLower(line)
		switch {
		case strings.HasPrefix(low, "block:"):
			fg = t.Red
		case strings.HasPrefix(low, "warn:"):
			fg = t.Yellow
		case strings.HasPrefix(low, "assert:"):
			fg = t.Yellow
		}
		g.PutString(row, contentX, clipLine(line, contentWidth), fg, t.Background, false)
		row++
	}
	if !OfferAIParts(d) {
		if msg := AIPartsBlockMessage(d); msg != "" {
			for _, line := range wrapBlurb(msg, contentWidth) {
				if row >= rowMax {
					break
				}
				g.PutString(row, contentX, line, t.Yellow, t.Background, false)
				row++
			}
		}
	}
	return row
}

func formatHardwareLine(cat *ui.Catalog, hw Hardware) string {
	gpu := cat.T("hardware.gpu_no")
	if hw.HasGPU {
		gpu = cat.T("hardware.gpu_yes")
	}
	disk := cat.Tf("welcome.hardware_disk_gb", hw.DiskGiB)
	if !hw.DiskKnown {
		disk = cat.T("welcome.hardware_disk_unknown")
	}
	return cat.Tf("welcome.hardware", hw.CPUCores, hw.RAMGiB, gpu, disk)
}

func renderLanguage(t ui.Theme, cat *ui.Catalog, d Draft, vs ViewState) string {
	g := ui.NewGrid(t)
	drawChrome(g, t, cat, StepLanguage, d)
	putTitle(g, t, cat, 2, "language.title", "language.subtitle")

	options := []struct {
		key string
		idx int
	}{
		{"language.option_en", 0},
		{"language.option_fr", 1},
	}
	// The highlighted row is the one the arrows move (r1.0.0 drew the saved
	// language instead, so Down looked dead while Enter still took Français).
	choice := vs.LangChoice
	for i, opt := range options {
		row := 6 + i*2
		sel := choice == opt.idx
		label := t.RadioMark(sel) + " " + cat.T(opt.key)
		if sel {
			fillRow(g, t, row, contentX, 30, t.Selection)
		}
		fg := t.Muted
		bold := false
		if sel {
			fg = t.White
			bold = true
		}
		g.PutString(row, contentX, label, fg, t.Background, bold)
	}
	arKey := "language.arabic_note"
	if !t.GlyphUTF8 {
		arKey = "language.arabic_note_ascii"
	}
	g.PutString(11, contentX, clipLine(cat.T(arKey), contentWidth), t.Dim, t.Background, false)
	return g.Render(t)
}

func renderPack(t ui.Theme, cat *ui.Catalog, hw Hardware, d Draft, vs ViewState) string {
	g := ui.NewGrid(t)
	drawChrome(g, t, cat, StepPack, d)
	g.PutString(2, contentX, cat.T("pack.title"), t.Cyan, t.Background, true)
	for i, line := range wrapBlurb(formatHardwareLine(cat, hw), contentWidth) {
		if i > 1 {
			break
		}
		g.PutString(3+i, contentX, line, t.Muted, t.Background, false)
	}

	header := cat.T("pack.table_header")
	g.PutString(6, contentX, header, t.Muted, t.Background, true)
	g.PutString(7, contentX, cat.T("pack.table_needs_hint"), t.Dim, t.Background, false)

	packs := Packs()
	// The highlight is the cursor Up/Down moves and Enter takes. rc12: it followed
	// the draft's pre-selected pack instead, so the cursor looked stuck while Enter
	// chose an invisible row (a paid pack, then the licence screen).
	sel := vs.PackIndex
	for i, p := range packs {
		row := 8 + i
		if row >= ui.MinRows-5 {
			break
		}
		fit := AssessFit(hw, p)
		mark, markFG := fitMark(t, fit)
		selected := i == sel
		if selected {
			fillRow(g, t, row, contentX, contentWidth, t.Selection)
		}
		prefix := "  "
		if selected {
			prefix = t.FocusMarker() + " "
		}
		name := displayPackName(cat, p.ID)
		needs := packNeedsLabel(cat, p)
		line := fmt.Sprintf("%s%-16s %3s  %s", prefix, name, p.SeatsLabel, needs)
		fg := t.Text
		bold := false
		if selected {
			fg = t.White
			bold = true
		}
		line = clipLine(line, contentWidth-len(mark)-1)
		g.PutString(row, contentX, line, fg, t.Background, bold)
		markCol := contentX + runewidth.StringWidth(line) + 1
		if markCol+len(mark) < contentX+contentWidth {
			g.PutString(row, markCol, mark, markFG, t.Background, true)
		}
	}

	// Blurb for selected pack + fit notes (mock-up rows 14–19).
	if sel >= 0 && sel < len(packs) {
		p := packs[sel]
		blurbKey := "pack.blurb." + string(p.ID)
		for i, line := range wrapBlurb(cat.T(blurbKey), contentWidth) {
			g.PutString(14+i, contentX, line, t.Muted, t.Background, false)
		}
		fit := AssessFit(hw, p)
		noteKey := fitNoteKey(fit, p.ID)
		if noteKey != "" {
			fg := t.Yellow
			if fit == FitFail {
				fg = t.Red
			}
			g.PutString(18, contentX, cat.T(noteKey), fg, t.Background, false)
		}
	}
	// Preflight plain words on the free rows under the pack list (do not cover fit notes).
	if len(d.Preflight.Issues) > 0 || d.Preflight.AIBlocked {
		_ = paintPreflightPlain(g, t, 15, 18, d)
	}
	return g.Render(t)
}

func fitNoteKey(fit Fit, id PackID) string {
	switch fit {
	case FitWarn:
		return "pack.warn." + string(id)
	case FitFail:
		return "pack.fail." + string(id)
	default:
		return ""
	}
}

func displayPackName(cat *ui.Catalog, id PackID) string {
	return cat.T("pack.name." + string(id))
}

func packNeedsLabel(cat *ui.Catalog, p PackDef) string {
	if p.SizedWithUs {
		return cat.T("pack.needs_sized")
	}
	if p.MinDiskGiB > 0 {
		return cat.Tf("pack.needs_row", p.MinCPU, p.MinRAMGiB, p.MinDiskGiB)
	}
	return p.NeedsLabel
}

func renderAgreement(t ui.Theme, cat *ui.Catalog, d Draft, vs ViewState) string {
	g := ui.NewGrid(t)
	drawChrome(g, t, cat, StepAgreement, d)
	putTitle(g, t, cat, 2, "agreement.title", "agreement.subtitle")

	lines := EULAVisibleLines(cat, vs.EULAScrollTop)
	for i, line := range lines {
		row := 5 + i
		bold := i == 0
		fg := t.Text
		if bold {
			fg = t.White
		}
		g.PutString(row, contentX+1, clipLine(line, contentWidth-4), fg, t.Background, bold)
	}

	scrollCol := ui.MinCols - 3
	g.PutString(5, scrollCol, "▲", t.Muted, t.Background, false)
	vp, total := EULAScrollMetrics(cat)
	for r := 6; r < 5+vp && r < 15; r++ {
		ch := '│'
		bg := t.Field
		if r == 5+vp-1 && vs.EULAScrollTop+vp >= total {
			ch = '█'
			bg = t.Cyan
		}
		g.Set(r, scrollCol, ch, t.Muted, bg, false)
	}
	g.PutString(15, scrollCol, "▼", t.Muted, t.Background, false)
	g.PutString(16, contentX+1, FormatEULAFootnote(cat, d.Lang), t.Dim, t.Background, false)

	accept := d.EULAAccept || vs.EULAAccept
	acceptRow := 18
	if accept {
		fillRow(g, t, acceptRow, contentX, 27, t.Selection)
	}
	box := t.CheckMark(accept)
	g.PutString(acceptRow, contentX+1, box+" "+cat.T("agreement.accept_label"), t.White, t.Background, accept)

	btnRow := 20
	if !vs.DeclineSelected {
		fillRow(g, t, btnRow, contentX, len(cat.T("agreement.continue"))+2, t.Blue)
		g.PutString(btnRow, contentX, " "+cat.T("agreement.continue")+" ", t.White, t.Background, true)
	} else {
		fillRow(g, t, btnRow, contentX, len(cat.T("agreement.continue"))+2, t.Field)
		g.PutString(btnRow, contentX, " "+cat.T("agreement.continue")+" ", t.Muted, t.Background, false)
	}
	declineX := contentX + runewidth.StringWidth(" "+cat.T("agreement.continue")+" ") + 1
	if vs.DeclineSelected {
		fillRow(g, t, btnRow, declineX, len(cat.T("agreement.decline"))+2, t.Field)
	}
	g.PutString(btnRow, declineX, " "+cat.T("agreement.decline")+" ", t.Muted, t.Background, false)

	if !EULAAtEnd(cat, vs.EULAScrollTop) && !d.EULAAtEnd {
		g.PutString(17, contentX, cat.T("agreement.scroll_gate"), t.Yellow, t.Background, false)
	}
	return g.Render(t)
}

func renderLicence(t ui.Theme, cat *ui.Catalog, d Draft, vs ViewState) string {
	g := ui.NewGrid(t)
	drawChrome(g, t, cat, StepLicence, d)
	putTitle(g, t, cat, 2, "licence.title", "licence.subtitle")

	if IsCommunityPack(d.Pack) {
		g.PutString(6, contentX, cat.T("licence.community_skip"), t.Green, t.Background, false)
		g.PutString(8, contentX, clipLine(cat.T("licence.community_detail"), contentWidth), t.Muted, t.Background, false)
		return g.Render(t)
	}

	g.PutString(6, contentX, cat.T("licence.field_label"), t.Text, t.Background, false)
	fieldX := contentX + 16
	fieldW := 40
	row := 7
	bg := t.Field
	if vs.LicenceFocused {
		bg = t.Selection
	}
	fillRow(g, t, row, fieldX, fieldW, bg)
	shown := strings.TrimSpace(vs.LicenceKey)
	display := clipLine(cat.T("licence.placeholder"), fieldW-2)
	cursorW := runewidth.StringWidth(display)
	if shown != "" {
		masked := strings.Repeat("•", len([]rune(shown)))
		if !t.GlyphUTF8 {
			masked = strings.Repeat("*", len(shown))
		}
		display = clipLine(masked, fieldW-2)
		cursorW = runewidth.StringWidth(display)
		g.PutString(row, fieldX+1, display, t.White, t.Background, false)
	} else {
		g.PutString(row, fieldX+1, display, t.Dim, t.Background, false)
	}
	if vs.LicenceFocused {
		g.PutString(row, fieldX+1+cursorW, t.FieldCursor(), t.Cyan, t.Background, false)
	}

	g.PutString(10, contentX, cat.T("licence.usb_hint"), t.Muted, t.Background, false)
	for _, issue := range ValidateStep(StepLicence, d) {
		fg := t.Yellow
		if issue.Level == "error" {
			fg = t.Red
		}
		g.PutString(12, contentX, clipLine(issue.Message, contentWidth), fg, t.Background, false)
	}
	return g.Render(t)
}

func maskSecret(s string) string {
	if len(s) <= 8 {
		return "••••••••"
	}
	return "SWG-LIC-v2.…" + "••••"
}

func fitMark(t ui.Theme, fit Fit) (string, lipgloss.Color) {
	switch fit {
	case FitOK:
		if t.GlyphUTF8 {
			return "✓", t.Green
		}
		return "OK", t.Green
	case FitWarn:
		if t.GlyphUTF8 {
			return "⚠", t.Yellow
		}
		return "!", t.Yellow
	case FitFail:
		if t.GlyphUTF8 {
			return "✗", t.Red
		}
		return "X", t.Red
	default:
		if t.GlyphUTF8 {
			return "·", t.Muted
		}
		return "-", t.Muted
	}
}

func fillRow(g *ui.Grid, t ui.Theme, row, col, width int, bg lipgloss.Color) {
	for c := col; c < col+width && c < ui.MinCols-1; c++ {
		g.Set(row, c, ' ', t.Text, bg, false)
	}
}

func clipLine(s string, maxW int) string {
	if runewidth.StringWidth(s) <= maxW {
		return s
	}
	out := ""
	w := 0
	for _, r := range s {
		rw := runewidth.RuneWidth(r)
		if w+rw > maxW-1 {
			return out + "…"
		}
		out += string(r)
		w += rw
	}
	return out
}

func wrapBlurb(s string, width int) []string {
	if s == "" {
		return nil
	}
	words := splitWords(s)
	var lines []string
	var cur string
	for _, word := range words {
		candidate := cur
		if candidate != "" {
			candidate += " "
		}
		candidate += word
		if runewidth.StringWidth(candidate) <= width {
			cur = candidate
			continue
		}
		if cur != "" {
			lines = append(lines, cur)
		}
		cur = word
	}
	if cur != "" {
		lines = append(lines, cur)
	}
	return lines
}

func splitWords(s string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ' ' {
			if i > start {
				out = append(out, s[start:i])
			}
			start = i + 1
		}
	}
	return out
}

// editionDisplayName is the product name of an image edition.
func editionDisplayName(e string) string {
	switch strings.ToLower(strings.TrimSpace(e)) {
	case "lite":
		return "Amastan Lite"
	case "community":
		return "Amastan Community"
	default:
		return "Amastan " + e
	}
}
