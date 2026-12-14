package ui

import (
	"strings"

	"github.com/charmbracelet/lipgloss"
)

// RenderLogo paints the brand mark at (startRow, startCol). Returns row count.
func RenderLogo(g *Grid, t Theme, startRow, startCol int) int {
	if g == nil {
		return 0
	}
	if !t.GlyphUTF8 {
		g.PutString(startRow, startCol, "AMASTAN", t.Cyan, t.Background, true)
		return 1
	}
	if len(logoColumns) == 0 {
		return 0
	}
	bg := t.Background
	for row := 0; row < logoRows; row++ {
		for col := 0; col < logoWidth; col++ {
			idx := row*logoWidth + col
			if idx >= len(logoColumns) {
				break
			}
			ch, fg, cellBg := halfBlockCell(t, logoColumns[idx], bg)
			if ch == ' ' {
				continue
			}
			g.Set(startRow+row, startCol+col, ch, fg, cellBg, false)
		}
	}
	return logoRows
}

func halfBlockCell(t Theme, col logoColumn, defaultBG lipgloss.Color) (rune, lipgloss.Color, lipgloss.Color) {
	hasTop := col.Top != nil
	hasBot := col.Bottom != nil
	if !hasTop && !hasBot {
		return ' ', t.Text, defaultBG
	}
	if hasTop && hasBot {
		fg := t.ColorFromRGB(col.Top.R, col.Top.G, col.Top.B)
		bg := t.ColorFromRGB(col.Bottom.R, col.Bottom.G, col.Bottom.B)
		return '▀', fg, bg
	}
	if hasTop {
		fg := t.ColorFromRGB(col.Top.R, col.Top.G, col.Top.B)
		return '▀', fg, defaultBG
	}
	fg := t.ColorFromRGB(col.Bottom.R, col.Bottom.G, col.Bottom.B)
	return '▄', fg, defaultBG
}

// LogoLines returns standalone ANSI lines for the mark (logoWidth wide).
func LogoLines(t Theme) []string {
	var lines []string
	bg := t.Background
	for row := 0; row < logoRows; row++ {
		var b strings.Builder
		for col := 0; col < logoWidth; col++ {
			idx := row*logoWidth + col
			ch, fg, cellBg := halfBlockCell(t, logoColumns[idx], bg)
			if ch == ' ' {
				b.WriteString(t.RenderStyled(t.Text, bg, false, " "))
				continue
			}
			st := lipgloss.NewStyle().Foreground(fg).Background(cellBg)
			if t.Mode == ColorNone {
				st = lipgloss.NewStyle()
			}
			b.WriteString(st.Render(string(ch)))
		}
		lines = append(lines, b.String())
	}
	return lines
}
