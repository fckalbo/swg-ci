package setup

import (
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
	tea "github.com/charmbracelet/bubbletea"
)

func testModelNetwork() *model {
	hw := Hardware{NICCount: 2, NICs: []string{"ens3", "ens4"}}
	cat, _ := ui.LoadCatalog(ui.LangEN)
	m := newModel(Options{Lang: ui.LangEN}, cat, hw)
	m.view.Step = StepNetwork
	m.view.Field = 0
	m.draft.Network.Mode = "linked"
	return m
}

func TestChoiceFieldSpaceCyclesMode(t *testing.T) {
	m := testModelNetwork()
	if m.draft.Network.Mode != "linked" {
		t.Fatal("setup")
	}
	_, _ = m.handleFormStepKey(tea.KeyMsg{Type: tea.KeySpace})
	if m.draft.Network.Mode != "isolated" {
		t.Fatalf("want isolated got %q", m.draft.Network.Mode)
	}
	_, _ = m.handleFormStepKey(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'x'}})
	if m.draft.Network.Mode != "isolated" {
		t.Fatalf("typed letter must not change mode: %q", m.draft.Network.Mode)
	}
}

func TestTextFieldBackspaceNotChoice(t *testing.T) {
	m := testModelNetwork()
	m.view.Field = 2
	m.draft.Network.MgmtAddr = "10.0.0.1/24"
	_, _ = m.handleFormStepKey(tea.KeyMsg{Type: tea.KeyBackspace, Runes: nil})
	if m.draft.Network.MgmtAddr != "10.0.0.1/24"[:len("10.0.0.1/24")-1] {
		t.Fatalf("got %q", m.draft.Network.MgmtAddr)
	}
}

func TestChoiceBackspaceIgnored(t *testing.T) {
	m := testModelNetwork()
	m.view.Field = 0
	before := m.draft.Network.Mode
	_, _ = m.handleFormStepKey(tea.KeyMsg{Type: tea.KeyBackspace, Runes: nil})
	if m.draft.Network.Mode != before {
		t.Fatalf("backspace must not toggle choice")
	}
}

func TestCertChoiceArrow(t *testing.T) {
	m := testModelNetwork()
	m.view.Step = StepCertificates
	m.view.Field = 0
	m.draft.Certs.Inspection = "generate"
	_, _ = m.handleFormStepKey(tea.KeyMsg{Type: tea.KeyRight})
	if m.draft.Certs.Inspection != "import" {
		t.Fatalf("got %q", m.draft.Certs.Inspection)
	}
}
