package ui

import (
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/mattn/go-runewidth"
)

// Grid is a fixed MinRows×MinCols character canvas with optional colours.
type Grid struct {
	cells [MinRows][MinCols]gridCell
	bg    lipgloss.Color // the theme background the grid starts with
}

type gridCell struct {
	ch   rune
	fg   lipgloss.Color
	bg   lipgloss.Color
	bold bool
}

// NewGrid returns a canvas cleared to spaces on the theme background.
func NewGrid(t Theme) *Grid {
	g := &Grid{bg: t.Background}
	for y := 0; y < MinRows; y++ {
		for x := 0; x < MinCols; x++ {
			g.cells[y][x] = gridCell{ch: ' ', fg: t.Text, bg: t.Background}
		}
	}
	return g
}

// Set writes one cell; fg/bg empty uses theme defaults.
func (g *Grid) Set(row, col int, ch rune, fg, bg lipgloss.Color, bold bool) {
	if row < 0 || row >= MinRows || col < 0 || col >= MinCols {
		return
	}
	if fg == "" {
		fg = lipgloss.Color("")
	}
	if bg == "" {
		bg = lipgloss.Color("")
	}
	// Text drawn on the plain background keeps a highlight already painted under
	// it (a selected menu row, a focused field). Until r1.0.2 the text cells
	// reset the highlight to black; invisible while only first characters were
	// coloured, a patchwork once whole runs were.
	if bg == g.bg {
		if under := g.cells[row][col].bg; under != "" && under != g.bg {
			bg = under
		}
	}
	g.cells[row][col] = gridCell{ch: ch, fg: fg, bg: bg, bold: bold}
}

// FillRect paints background over existing cells in [col, col+width).
func (g *Grid) FillRect(row, col, width int, bg lipgloss.Color) {
	if row < 0 || row >= MinRows || width <= 0 {
		return
	}
	for x := col; x < col+width && x < MinCols; x++ {
		if x < 0 {
			continue
		}
		c := g.cells[row][x]
		g.cells[row][x] = gridCell{ch: c.ch, fg: c.fg, bg: bg, bold: c.bold}
	}
}

// PutString writes runes left-to-right without styling beyond fg/bg/bold.
func (g *Grid) PutString(row, col int, s string, fg, bg lipgloss.Color, bold bool) {
	colPos := col
	for _, r := range s {
		if colPos >= MinCols {
			break
		}
		w := runewidth.RuneWidth(r)
		if w < 1 {
			continue
		}
		g.Set(row, colPos, r, fg, bg, bold)
		colPos += w
	}
}

// Render returns the full screen as ANSI text (includes trailing newline per row).
func (g *Grid) Render(t Theme) string {
	var b strings.Builder
	for y := 0; y < MinRows; y++ {
		b.WriteString(g.renderRow(t, y))
		if y < MinRows-1 {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// renderRow styles each run of same-style cells as one unit. Until r1.0.2 only a
// run's first character went through the style (colour, character, reset) and
// the rest followed the reset as plain text, so every coloured run showed its
// colour on the first character only.
func (g *Grid) renderRow(t Theme, y int) string {
	var b strings.Builder
	var run strings.Builder
	var cur gridCell
	flush := func() {
		if run.Len() > 0 {
			b.WriteString(cellStyle(t, cur).Render(run.String()))
			run.Reset()
		}
	}
	for x := 0; x < MinCols; x++ {
		c := g.cells[y][x]
		if c.ch == 0 {
			c.ch = ' '
		}
		if x > 0 && !cellsSameStyle(cur, c) {
			flush()
		}
		cur = c
		run.WriteRune(c.ch)
	}
	flush()
	return b.String()
}

func cellsSameStyle(a, b gridCell) bool {
	return a.fg == b.fg && a.bg == b.bg && a.bold == b.bold
}

func cellStyle(t Theme, c gridCell) lipgloss.Style {
	if t.Mode == ColorNone {
		if c.bold {
			return lipgloss.NewStyle().Bold(true)
		}
		return lipgloss.NewStyle()
	}
	st := lipgloss.NewStyle()
	if c.fg != "" {
		st = st.Foreground(c.fg)
	}
	if c.bg != "" {
		st = st.Background(c.bg)
	}
	if c.bold {
		st = st.Bold(true)
	}
	return st
}
