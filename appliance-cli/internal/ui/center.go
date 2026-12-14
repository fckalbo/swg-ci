package ui

import "strings"

// CenterScreen places a MinCols×MinRows screen in the middle of a larger
// terminal. The layout itself stays 80×24 (golden tests, serial consoles);
// only blank margin is added. Unknown or small sizes return the screen as is.
func CenterScreen(screen string, width, height int) string {
	left := 0
	if width > MinCols {
		left = (width - MinCols) / 2
	}
	top := 0
	if height > MinRows {
		top = (height - MinRows) / 2
	}
	if left == 0 && top == 0 {
		return screen
	}
	pad := strings.Repeat(" ", left)
	lines := strings.Split(screen, "\n")
	var b strings.Builder
	b.Grow(len(screen) + top + len(lines)*left)
	for i := 0; i < top; i++ {
		b.WriteByte('\n')
	}
	for i, l := range lines {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(pad)
		b.WriteString(l)
	}
	return b.String()
}
