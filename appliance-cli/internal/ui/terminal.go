package ui

import (
	"os"
	"strings"
)

// DetectGlyphUTF8 reports whether the console can render multi-byte UTF-8 glyphs.
// Locale order: LC_ALL, LC_CTYPE, LANG. TERM of linux, dumb, or empty forces ASCII.
func DetectGlyphUTF8() bool {
	term := strings.ToLower(strings.TrimSpace(os.Getenv("TERM")))
	if term == "" || term == "linux" || term == "dumb" {
		return false
	}
	locale := strings.TrimSpace(os.Getenv("LC_ALL"))
	if locale == "" {
		locale = strings.TrimSpace(os.Getenv("LC_CTYPE"))
	}
	if locale == "" {
		locale = strings.TrimSpace(os.Getenv("LANG"))
	}
	locale = strings.ToLower(locale)
	return strings.Contains(locale, "utf-8") || strings.Contains(locale, "utf8")
}

// CheckMark returns a tick box label for this theme's glyph mode.
func (t Theme) CheckMark(checked bool) string {
	if checked {
		if t.GlyphUTF8 {
			return "[✓]"
		}
		return "[x]"
	}
	return "[ ]"
}

// OkFail returns OK / FAIL or OK / X for probe lines.
func (t Theme) OkFail(ok bool) string {
	if t.GlyphUTF8 {
		if ok {
			return "OK"
		}
		return "FAIL"
	}
	if ok {
		return "OK"
	}
	return "X"
}

// FocusMarker is the row prefix for a focused form field.
func (t Theme) FocusMarker() string {
	if t.GlyphUTF8 {
		return "▸"
	}
	return ">"
}

// FieldCursor is shown at the end of the focused field value.
func (t Theme) FieldCursor() string {
	if t.GlyphUTF8 {
		return "▏"
	}
	return "|"
}

// RadioMark is the language/pack radio bullet.
func (t Theme) RadioMark(selected bool) string {
	if t.GlyphUTF8 {
		if selected {
			return "◉"
		}
		return "○"
	}
	if selected {
		return "(*)"
	}
	return "( )"
}

// FitMarkASCII returns pack table mark when not using Unicode fit glyphs.
func (t Theme) FitMarkUnicode(fit rune) string {
	if t.GlyphUTF8 {
		return string(fit)
	}
	switch fit {
	case '✓', 'v', 'V':
		return "OK"
	case '⚠':
		return "!"
	case '✗':
		return "X"
	default:
		return "-"
	}
}
