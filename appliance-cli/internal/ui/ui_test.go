package ui

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/mattn/go-runewidth"
)

// SGR sequences using 16-colour codes (possibly combined, e.g. 90;40m).
var ansi16SGR = regexp.MustCompile(`\x1b\[(?:3[0-7]|9[0-7]|4[0-7])(?:;(?:3[0-7]|9[0-7]|4[0-7]))*m`)

func TestCatalogENFR(t *testing.T) {
	en, err := LoadCatalog(LangEN)
	if err != nil {
		t.Fatal(err)
	}
	fr, err := LoadCatalog(LangFR)
	if err != nil {
		t.Fatal(err)
	}
	if en.T("brand.tagline") != "AI Secure Web Gateway" {
		t.Fatalf("en tagline: %q", en.T("brand.tagline"))
	}
	if fr.T("brand.tagline") != "Passerelle Web Sécurisée IA" {
		t.Fatalf("fr tagline: %q", fr.T("brand.tagline"))
	}
	if got := en.Tf("footer.step_of", 3, 16); got != "Step 3 of 16" {
		t.Fatalf("footer fmt: %q", got)
	}
}

func TestDetectColorMode(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	if DetectColorMode() != ColorNone {
		t.Fatalf("NO_COLOR should force ColorNone")
	}
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "linux")
	if DetectColorMode() != ColorANSI16 {
		t.Fatalf("TERM=linux should be ANSI16")
	}
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("COLORTERM", "truecolor")
	if DetectColorMode() != ColorTrue {
		t.Fatalf("truecolor term expected")
	}
}

func TestLogoDimensions(t *testing.T) {
	if logoWidth != 22 || logoRows != 12 {
		t.Fatalf("logo size %d×%d", logoWidth, logoRows)
	}
	if len(logoColumns) != logoWidth*logoRows {
		t.Fatalf("logo columns %d want %d", len(logoColumns), logoWidth*logoRows)
	}
	nonEmpty := 0
	for _, c := range logoColumns {
		if c.Top != nil || c.Bottom != nil {
			nonEmpty++
		}
	}
	if nonEmpty < 50 {
		t.Fatalf("logo too sparse: %d cells", nonEmpty)
	}
}

func TestPutStringAdvancesByRuneWidth(t *testing.T) {
	tm := NewThemeForMode(ColorNone)
	g := NewGrid(tm)
	// "É" is one rune, one column; old byte-index loop would misalign following ASCII.
	g.PutString(0, 0, "Éx", tm.Text, tm.Background, false)
	if g.cells[0][0].ch != 'É' || g.cells[0][1].ch != 'x' {
		t.Fatalf("cells after Éx: %q %q", g.cells[0][0].ch, g.cells[0][1].ch)
	}
}

func TestGoldenSetupShell(t *testing.T) {
	modes := []struct {
		name string
		mode ColorMode
		lang Lang
	}{
		{"truecolor_en", ColorTrue, LangEN},
		{"ansi16_en", ColorANSI16, LangEN},
		{"nocolor_en", ColorNone, LangEN},
		{"truecolor_fr", ColorTrue, LangFR},
	}
	outputs := make(map[string]string, len(modes))
	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			cat, err := LoadCatalog(tc.lang)
			if err != nil {
				t.Fatal(err)
			}
			theme := NewThemeForMode(tc.mode)
			got := RenderSetupChrome(theme, cat, 0)
			outputs[tc.name] = got
			assertLines(t, got, MinRows)
			assertSetupShellLayout(t, got, cat)
			assertColorEncoding(t, tc.mode, got)

			path := filepath.Join("testdata", "setup_shell_"+tc.name+".golden")
			if os.Getenv("UPDATE_GOLDEN") != "" {
				if err := os.MkdirAll("testdata", 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("missing golden %s (run UPDATE_GOLDEN=1 go test ./internal/ui/...): %v", path, err)
			}
			if string(want) != got {
				t.Fatalf("golden mismatch %s (%d bytes got, %d want)", path, len(got), len(want))
			}
		})
	}
	if t.Failed() {
		return
	}
	if outputs["truecolor_en"] == outputs["ansi16_en"] || outputs["truecolor_en"] == outputs["nocolor_en"] || outputs["ansi16_en"] == outputs["nocolor_en"] {
		t.Fatal("EN goldens for truecolor, ansi16, and nocolor must all differ")
	}
}

func assertColorEncoding(t *testing.T, mode ColorMode, s string) {
	t.Helper()
	switch mode {
	case ColorTrue:
		if !strings.Contains(s, "38;2;") {
			t.Fatal("truecolor output must contain 38;2; SGR sequences")
		}
	case ColorANSI16:
		if strings.Contains(s, "38;2;") {
			t.Fatal("ansi16 output must not use truecolor 38;2; sequences")
		}
		if !ansi16SGR.MatchString(s) {
			t.Fatal("ansi16 output must contain 16-colour SGR codes (30–37, 90–97, 40–47)")
		}
	case ColorNone:
		if strings.Contains(s, "\x1b") {
			t.Fatal("nocolor output must not contain ESC")
		}
	}
}

func assertSetupShellLayout(t *testing.T, raw string, cat *Catalog) {
	t.Helper()
	plain := stripANSI(raw)
	lines := strings.Split(plain, "\n")
	if len(lines) != MinRows {
		t.Fatalf("layout rows: %d", len(lines))
	}
	top := lines[0]
	if !strings.Contains(top, "╭") || !strings.HasSuffix(strings.TrimSpace(top), "╮") {
		t.Fatalf("top frame missing corners: %q", top)
	}
	bottom := lines[MinRows-1]
	if !strings.Contains(bottom, "╰") || !strings.HasSuffix(strings.TrimSpace(bottom), "╯") {
		t.Fatalf("bottom frame missing corners: %q", bottom)
	}
	footer := lines[MinRows-2]
	if !strings.Contains(footer, "├") || !strings.Contains(footer, "┤") {
		t.Fatalf("footer divider missing: %q", footer)
	}
	if !strings.Contains(footer, stripANSI(strings.TrimSpace(cat.Tf("footer.step_of", 1, 16)))) {
		t.Fatalf("footer missing step label: %q", footer)
	}
	if !strings.Contains(plain, cat.T("step.welcome")) {
		t.Fatal("missing welcome step in list")
	}
	const dividerCol = StepPanelWidth + 1 // column 23
	for row := 1; row <= MinRows-3; row++ {
		if row >= len(lines) {
			t.Fatalf("missing row %d for divider check", row)
		}
		ch := displayCellAt(lines[row], dividerCol)
		if ch != '│' {
			t.Fatalf("row %d col %d: got %q want │ (step label overflow?)", row, dividerCol, ch)
		}
	}
	if ch := displayCellAt(lines[MinRows-2], dividerCol); ch != '┴' {
		t.Fatalf("footer junction col %d: got %q want ┴", dividerCol, ch)
	}
}

func displayCellAt(line string, col int) rune {
	x := 0
	for _, r := range line {
		if x == col {
			return r
		}
		w := runewidth.RuneWidth(r)
		if w < 1 {
			continue
		}
		x += w
	}
	return 0
}

func assertLines(t *testing.T, s string, rows int) {
	t.Helper()
	lines := strings.Split(s, "\n")
	if len(lines) != rows {
		t.Fatalf("row count %d want %d", len(lines), rows)
	}
}

// stripANSI removes CSI sequences for substring checks.
func stripANSI(s string) string {
	var b strings.Builder
	i := 0
	for i < len(s) {
		if s[i] == '\x1b' && i+1 < len(s) && s[i+1] == '[' {
			i += 2
			for i < len(s) && !((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z')) {
				i++
			}
			i++
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// Until r1.0.2 a coloured run had its colour on the first character only (seen as
// red first letters on the Linux console): the rest followed a reset as plain text.
func TestColouredRunKeepsItsColourOnEveryCharacter(t *testing.T) {
	th := NewThemeForModeGlyphs(ColorANSI16, true)
	g := NewGrid(th)
	g.PutString(1, 2, "ERROR", th.Red, th.Background, false)
	row := g.renderRow(th, 1)
	i := strings.Index(row, "ERROR")
	if i < 0 {
		t.Fatalf("ERROR not written as one run: %q", row)
	}
	if j := strings.LastIndex(row[:i], "\x1b[0m"); j > strings.LastIndex(row[:i], "\x1b[9") {
		t.Fatalf("a reset sits between the colour and the text: %q", row[:i+5])
	}
}

func TestTextOnAHighlightKeepsTheHighlight(t *testing.T) {
	th := NewThemeForModeGlyphs(ColorANSI16, true)
	g := NewGrid(th)
	g.FillRect(2, 0, 20, th.Selection)
	g.PutString(2, 2, "Status", th.White, th.Background, true)
	for x := 0; x < 20; x++ {
		if g.cells[2][x].bg != th.Selection {
			t.Fatalf("cell %d lost the highlight: %q", x, g.cells[2][x].bg)
		}
	}
	g.PutString(3, 2, "plain", th.Text, th.Background, false)
	if g.cells[3][2].bg != th.Background {
		t.Fatal("text off a highlight must stay on the background")
	}
}
