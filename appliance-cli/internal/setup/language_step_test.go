package setup

import (
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
	tea "github.com/charmbracelet/bubbletea"
)

func languageStepModel(t *testing.T) *model {
	t.Helper()
	withEditionFile(t, "")
	m := newModel(Options{Lang: ui.LangEN, ColorMode: ui.ColorNone}, ui.DefaultCatalog(), GoldenHardware())
	m.handleKey(tea.KeyMsg{Type: tea.KeyEnter}) // Welcome -> Language
	if m.view.Step != StepLanguage {
		t.Fatalf("step %d, want Language", m.view.Step)
	}
	return m
}

func selectedLanguageRow(view string) string {
	for _, line := range strings.Split(view, "\n") {
		if strings.Contains(line, "(*)") {
			return line
		}
	}
	return ""
}

// r1.0.0: Down moved the hidden choice but the screen kept showing English.
func TestLanguageDownShowsFrancais(t *testing.T) {
	m := languageStepModel(t)
	m.handleKey(tea.KeyMsg{Type: tea.KeyDown})
	if row := selectedLanguageRow(m.View()); !strings.Contains(row, "Français") {
		t.Fatalf("after Down the selected row is %q, want Français", row)
	}
	m.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	if m.draft.Lang != ui.LangFR {
		t.Fatalf("draft language %q after choosing Français", m.draft.Lang)
	}
}

func TestLanguageTabAndSpaceToggle(t *testing.T) {
	m := languageStepModel(t)
	m.handleKey(tea.KeyMsg{Type: tea.KeyTab})
	if m.view.LangChoice != 1 {
		t.Fatal("Tab should select Français")
	}
	m.handleKey(tea.KeyMsg{Type: tea.KeySpace})
	if m.view.LangChoice != 0 {
		t.Fatal("Space should toggle back to English")
	}
}

func TestLanguageBackFromAgreementShowsSavedChoice(t *testing.T) {
	m := languageStepModel(t)
	m.handleKey(tea.KeyMsg{Type: tea.KeyDown})
	m.handleKey(tea.KeyMsg{Type: tea.KeyEnter}) // Français, on to the next step
	m.view.LangChoice = 0                       // stale value from elsewhere
	for m.view.Step > StepLanguage {
		m.handleKey(tea.KeyMsg{Type: tea.KeyEsc})
	}
	if m.view.LangChoice != 1 {
		t.Fatalf("back on Language the choice is %d, want the saved Français", m.view.LangChoice)
	}
}

// r1.0.1-rc1: choosing Français changed the agreement file but Setup stayed in English.
func TestChoosingFrancaisSwitchesSetupText(t *testing.T) {
	m := languageStepModel(t)
	m.handleKey(tea.KeyMsg{Type: tea.KeyDown})
	m.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	view := m.View()
	if !strings.Contains(view, "Étapes") {
		t.Fatalf("next step is not in French:\n%s", view)
	}
	for m.view.Step > StepLanguage {
		m.handleKey(tea.KeyMsg{Type: tea.KeyEsc})
	}
	m.handleKey(tea.KeyMsg{Type: tea.KeyUp})
	m.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	if !strings.Contains(m.View(), "Steps") {
		t.Fatal("switching back to English did not change the text")
	}
}
