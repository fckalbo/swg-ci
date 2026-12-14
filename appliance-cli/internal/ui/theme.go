package ui

import (
	"fmt"
	"os"
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// MinCols and MinRows are the minimum terminal size for setup and console screens.
const (
	MinCols = 80
	MinRows = 24
)

// ColorMode selects how palette colours are rendered to the terminal.
type ColorMode int

const (
	ColorTrue ColorMode = iota
	ColorANSI16
	ColorNone
)

// DetectColorMode reads NO_COLOR, CLICOLOR_FORCE, and TERM.
func DetectColorMode() ColorMode {
	if os.Getenv("NO_COLOR") != "" {
		return ColorNone
	}
	if force := os.Getenv("CLICOLOR_FORCE"); force == "0" {
		return ColorNone
	}
	term := strings.ToLower(os.Getenv("TERM"))
	switch term {
	case "", "dumb", "unknown":
		return ColorNone
	case "linux":
		return ColorANSI16
	}
	if os.Getenv("COLORTERM") == "" && !strings.Contains(term, "256") && !strings.Contains(term, "color") {
		return ColorANSI16
	}
	return ColorTrue
}

// Theme holds lipgloss styles for one colour mode.
type Theme struct {
	Mode ColorMode
	// GlyphUTF8 selects Unicode console glyphs (▸ ✓ ◉) vs ASCII (> [x] (*)).
	GlyphUTF8 bool

	Background lipgloss.Color
	Panel      lipgloss.Color
	Border     lipgloss.Color
	Text       lipgloss.Color
	Muted      lipgloss.Color
	Dim        lipgloss.Color
	Cyan       lipgloss.Color
	Green      lipgloss.Color
	Yellow     lipgloss.Color
	Red        lipgloss.Color
	Blue       lipgloss.Color
	Field      lipgloss.Color
	Selection  lipgloss.Color
	White      lipgloss.Color

	styleBorder   lipgloss.Style
	styleText     lipgloss.Style
	styleMuted    lipgloss.Style
	styleCyan     lipgloss.Style
	styleGreen    lipgloss.Style
	styleYellow   lipgloss.Style
	styleDim      lipgloss.Style
	stylePanel    lipgloss.Style
	styleSelect   lipgloss.Style
	styleBoldText lipgloss.Style
}

// NewTheme builds the mock-up palette for mode.
func NewTheme(mode ColorMode) Theme {
	t := Theme{Mode: mode, GlyphUTF8: true}
	switch mode {
	case ColorNone:
		t.Background = lipgloss.Color("0")
		t.Panel = lipgloss.Color("0")
		t.Border = lipgloss.Color("7")
		t.Text = lipgloss.Color("7")
		t.Muted = lipgloss.Color("8")
		t.Dim = lipgloss.Color("8")
		t.Cyan = lipgloss.Color("7")
		t.Green = lipgloss.Color("7")
		t.Yellow = lipgloss.Color("7")
		t.Red = lipgloss.Color("7")
		t.Blue = lipgloss.Color("7")
		t.Field = lipgloss.Color("0")
		t.Selection = lipgloss.Color("0")
		t.White = lipgloss.Color("15")
	case ColorANSI16:
		t.Background = lipgloss.Color("0")
		t.Panel = lipgloss.Color("0")
		t.Border = lipgloss.Color("8")
		t.Text = lipgloss.Color("7")
		t.Muted = lipgloss.Color("8")
		t.Dim = lipgloss.Color("8")
		t.Cyan = lipgloss.Color("14")
		t.Green = lipgloss.Color("10")
		t.Yellow = lipgloss.Color("11")
		t.Red = lipgloss.Color("9")
		t.Blue = lipgloss.Color("12")
		t.Field = lipgloss.Color("0")
		t.Selection = lipgloss.Color("4")
		t.White = lipgloss.Color("15")
	default:
		t.Background = lipgloss.Color("#0d1117")
		t.Panel = lipgloss.Color("#11161d")
		t.Border = lipgloss.Color("#30363d")
		t.Text = lipgloss.Color("#e6edf3")
		t.Muted = lipgloss.Color("#8b949e")
		t.Dim = lipgloss.Color("#586069")
		t.Cyan = lipgloss.Color("#22d3ee")
		t.Green = lipgloss.Color("#3fb950")
		t.Yellow = lipgloss.Color("#d29922")
		t.Red = lipgloss.Color("#f85149")
		t.Blue = lipgloss.Color("#1f6feb")
		t.Field = lipgloss.Color("#21262d")
		t.Selection = lipgloss.Color("#162d46")
		t.White = lipgloss.Color("#ffffff")
	}
	bg := lipgloss.Color(t.Background)
	t.styleBorder = lipgloss.NewStyle().Foreground(t.Border).Background(bg)
	t.styleText = lipgloss.NewStyle().Foreground(t.Text).Background(bg)
	t.styleBoldText = lipgloss.NewStyle().Foreground(t.Text).Background(bg).Bold(true)
	t.styleMuted = lipgloss.NewStyle().Foreground(t.Muted).Background(bg)
	t.styleCyan = lipgloss.NewStyle().Foreground(t.Cyan).Background(bg).Bold(true)
	t.styleGreen = lipgloss.NewStyle().Foreground(t.Green).Background(bg)
	t.styleYellow = lipgloss.NewStyle().Foreground(t.Yellow).Background(bg)
	t.styleDim = lipgloss.NewStyle().Foreground(t.Dim).Background(bg)
	t.stylePanel = lipgloss.NewStyle().Background(t.Panel)
	t.styleSelect = lipgloss.NewStyle().Foreground(t.White).Background(t.Selection).Bold(true)
	return t
}

// RenderStyled returns s with theme colours; plain when ColorNone.
func (t Theme) RenderStyled(fg lipgloss.Color, bg lipgloss.Color, bold bool, s string) string {
	if t.Mode == ColorNone {
		if bold {
			return lipgloss.NewStyle().Bold(true).Render(s)
		}
		return s
	}
	st := lipgloss.NewStyle().Foreground(fg)
	if bg != "" {
		st = st.Background(bg)
	}
	if bold {
		st = st.Bold(true)
	}
	return st.Render(s)
}

func (t Theme) border(s string) string   { return t.styleBorder.Render(s) }
func (t Theme) text(s string) string     { return t.styleText.Render(s) }
func (t Theme) boldText(s string) string { return t.styleBoldText.Render(s) }
func (t Theme) muted(s string) string    { return t.styleMuted.Render(s) }
func (t Theme) cyan(s string) string     { return t.styleCyan.Render(s) }
func (t Theme) green(s string) string    { return t.styleGreen.Render(s) }
func (t Theme) yellow(s string) string   { return t.styleYellow.Render(s) }
func (t Theme) dim(s string) string      { return t.styleDim.Render(s) }

// ColorFromRGB maps an RGB pixel to a lipgloss colour for the active mode.
func (t Theme) ColorFromRGB(r, g, b uint8) lipgloss.Color {
	switch t.Mode {
	case ColorNone:
		return t.Text
	case ColorANSI16:
		return lipgloss.Color(fmtANSI16(r, g, b))
	default:
		return lipgloss.Color(fmt.Sprintf("#%02x%02x%02x", r, g, b))
	}
}

func fmtANSI16(r, g, b uint8) string {
	// Map RGB to the standard 16 ANSI colours (0–15).
	bright := int(r)+int(g)+int(b) > 380
	switch {
	case int(g) > int(r)+30 && int(g) > int(b)+20:
		if bright {
			return "10"
		}
		return "2"
	case int(r) > int(g)+30 && int(r) > int(b)+30:
		if bright {
			return "9"
		}
		return "1"
	case int(b) > int(r)+20 && int(b) > int(g)+20:
		if bright {
			return "12"
		}
		return "4"
	case int(r) > 200 && int(g) > 180:
		if bright {
			return "11"
		}
		return "3"
	case int(r)+int(g)+int(b) > 620:
		return "15"
	case int(r)+int(g)+int(b) > 300:
		return "7"
	default:
		return "8"
	}
}

// BackgroundStyle fills a run of spaces with the default background.
func (t Theme) BackgroundStyle() lipgloss.Style {
	return lipgloss.NewStyle().Background(t.Background)
}
