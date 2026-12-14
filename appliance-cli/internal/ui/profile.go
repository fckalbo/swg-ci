package ui

import (
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/termenv"
)

// InstallColorProfile pins lipgloss/termenv rendering for tests and stable output.
func InstallColorProfile(mode ColorMode) {
	switch mode {
	case ColorTrue:
		lipgloss.SetColorProfile(termenv.TrueColor)
	case ColorANSI16:
		lipgloss.SetColorProfile(termenv.ANSI)
	default:
		lipgloss.SetColorProfile(termenv.Ascii)
	}
}

// NewThemeForMode sets the terminal colour profile then builds the theme palette.
// Glyph mode is detected from the environment (see DetectGlyphUTF8).
func NewThemeForMode(mode ColorMode) Theme {
	return NewThemeForModeGlyphs(mode, DetectGlyphUTF8())
}

// NewThemeForModeGlyphs sets colour profile and an explicit UTF-8 vs ASCII glyph mode.
func NewThemeForModeGlyphs(mode ColorMode, glyphUTF8 bool) Theme {
	InstallColorProfile(mode)
	t := NewTheme(mode)
	t.GlyphUTF8 = glyphUTF8
	return t
}
