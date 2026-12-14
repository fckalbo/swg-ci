package ui

import (
	"strings"
	"testing"
)

func screenOf(ch string) string {
	rows := make([]string, MinRows)
	for i := range rows {
		rows[i] = strings.Repeat(ch, MinCols)
	}
	return strings.Join(rows, "\n")
}

func TestCenterScreenUnchangedAtMinimumOrUnknownSize(t *testing.T) {
	s := screenOf("x")
	for _, sz := range [][2]int{{0, 0}, {MinCols, MinRows}, {60, 20}} {
		if got := CenterScreen(s, sz[0], sz[1]); got != s {
			t.Fatalf("size %v: screen changed", sz)
		}
	}
}

func TestCenterScreenOnLinuxConsole(t *testing.T) {
	// 1280×800 framebuffer with an 8×16 font: 160×50.
	got := CenterScreen(screenOf("x"), 160, 50)
	lines := strings.Split(got, "\n")
	if len(lines) != 13+MinRows {
		t.Fatalf("lines = %d, want %d", len(lines), 13+MinRows)
	}
	for i := 0; i < 13; i++ {
		if lines[i] != "" {
			t.Fatalf("top margin line %d not blank", i)
		}
	}
	want := strings.Repeat(" ", 40) + strings.Repeat("x", MinCols)
	if lines[13] != want || lines[len(lines)-1] != want {
		t.Fatalf("frame rows not shifted 40 columns")
	}
}
