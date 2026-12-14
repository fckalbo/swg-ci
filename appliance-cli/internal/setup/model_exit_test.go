package setup

import (
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
	tea "github.com/charmbracelet/bubbletea"
)

func TestDeclineQuitsWithExitOnePath(t *testing.T) {
	hw := GoldenHardware()
	cat, _ := ui.LoadCatalog(ui.LangEN)
	m := newModel(Options{Lang: ui.LangEN}, cat, hw)
	m.view.Step = StepAgreement
	m.view.DeclineSelected = true
	m.draft.EULAAtEnd = true
	out, cmd := m.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	fm := out.(*model)
	if cmd == nil || !fm.quitting || fm.done {
		t.Fatal("decline should set quitting without done")
	}
	if !(fm.quitting && !fm.done) {
		t.Fatal("runInteractive should return exit 1")
	}
}

func TestCtrlCQuitsWithoutDone(t *testing.T) {
	hw := GoldenHardware()
	cat, _ := ui.LoadCatalog(ui.LangEN)
	m := newModel(Options{Lang: ui.LangEN}, cat, hw)
	out, cmd := m.handleKey(tea.KeyMsg{Type: tea.KeyCtrlC})
	fm := out.(*model)
	if cmd == nil || !fm.quitting || fm.done {
		t.Fatal("ctrl+c should quit")
	}
}
