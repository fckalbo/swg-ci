package setup

import (
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
	"github.com/mattn/go-runewidth"
)

func TestRenderedScreensMaxWidth80(t *testing.T) {
	hw := GoldenHardware()
	d := GoldenDraft(hw)
	steps := []int{
		StepWelcome, StepLanguage, StepPack, StepAgreement, StepLicence,
		StepNetwork, StepNameTime, StepAccounts, StepCertificates, StepStorage,
		StepDirectory, StepAlerts, StepTraffic, StepReview,
	}
	for _, lang := range []ui.Lang{ui.LangEN, ui.LangFR} {
		cat, err := ui.LoadCatalog(lang)
		if err != nil {
			t.Fatal(err)
		}
		if lang == ui.LangFR {
			d.Lang = ui.LangFR
		}
		theme := ui.NewThemeForModeGlyphs(ui.ColorNone, true)
		for _, step := range steps {
			got := Render(theme, cat, hw, d, DefaultView(step))
			lines := strings.Split(got, "\n")
			for i, line := range lines {
				line = strings.TrimRight(line, "\r")
				w := runewidth.StringWidth(stripANSI(line))
				if w > ui.MinCols {
					t.Fatalf("%s step %d row %d width %d > %d: %q", lang, step, i, w, ui.MinCols, line)
				}
				if i > 0 && i < len(lines)-2 {
					raw := stripANSI(line)
					if runewidth.StringWidth(raw) >= ui.MinCols {
						last := runewidth.Truncate(raw, ui.MinCols, "")
						if last == "" || []rune(last)[len([]rune(last))-1] != '│' {
							t.Fatalf("%s step %d row %d want right border in col %d: %q", lang, step, i, ui.MinCols, raw)
						}
					}
				}
			}
		}
	}
}

func stripANSI(s string) string {
	var out strings.Builder
	in := false
	for _, r := range s {
		if r == '\x1b' {
			in = true
			continue
		}
		if in {
			if r == 'm' {
				in = false
			}
			continue
		}
		out.WriteRune(r)
	}
	return out.String()
}
