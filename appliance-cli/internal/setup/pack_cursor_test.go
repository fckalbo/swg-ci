package setup

import (
	"regexp"
	"strings"
	"testing"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
)

// rc12 hardware (6 vCPU, 37 GiB, 125 GB): the suggestion was Business 50, a paid
// pack, on a licence-free Community image.
func TestBestPackIndexPrefersFreePack(t *testing.T) {
	// Disk must clear the W4-HW-d global floor (150 GB); 200 GiB still prefers free Community.
	hw := Hardware{CPUCores: 6, RAMGiB: 37, DiskGiB: 200, DiskKnown: true}
	if p := Packs()[BestPackIndex(hw)]; p.ID != PackCommunityStandard {
		t.Fatalf("suggested %s, want %s", p.ID, PackCommunityStandard)
	}
}

// rc12: Up/Down moved PackIndex but the highlight followed draft.Pack, so the
// cursor looked stuck and Enter took a row the operator could not see.
func TestPackHighlightFollowsCursor(t *testing.T) {
	applyFixtureEnv(t, t.TempDir())
	hw := Hardware{CPUCores: 6, RAMGiB: 37, DiskGiB: 200, DiskKnown: true}
	cat, _ := ui.LoadCatalog(ui.LangEN)
	m := newModel(Options{Lang: ui.LangEN}, cat, hw)
	m.probe = staticProbe{}
	m.view.Step = StepPack
	m = press(m, tea.KeyMsg{Type: tea.KeyUp})
	want := displayPackName(cat, Packs()[m.view.PackIndex].ID)
	marker := m.theme.FocusMarker()
	plain := regexp.MustCompile("\x1b\\[[0-9;]*m").ReplaceAllString(m.View(), "")
	for _, line := range strings.Split(plain, "\n") {
		if strings.Contains(line, marker+" "+want) {
			return
		}
	}
	t.Fatalf("highlight is not on %q (PackIndex %d) after Up:\n%s", want, m.view.PackIndex, plain)
}
