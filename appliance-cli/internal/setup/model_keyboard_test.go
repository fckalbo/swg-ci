package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
	tea "github.com/charmbracelet/bubbletea"
)

func TestFormTypingAllASCIIViaUpdate(t *testing.T) {
	hw := GoldenHardware()
	cat, _ := ui.LoadCatalog(ui.LangEN)
	want := strings.Builder{}
	for c := rune(0x20); c <= 0x7e; c++ {
		want.WriteRune(c)
	}
	payload := want.String()

	steps := []struct {
		step  int
		field int
		get   func(m *model) string
	}{
		{StepNetwork, 5, func(m *model) string { return m.draft.Network.Gateway }},
		{StepNameTime, 0, func(m *model) string { return m.draft.Identity.Hostname }},
		{StepNameTime, 1, func(m *model) string { return m.draft.Identity.AdminFQDN }},
		{StepNameTime, 2, func(m *model) string { return m.draft.Identity.Timezone }},
		{StepAccounts, 0, func(m *model) string { return m.draft.Accounts.AdminUser }},
		{StepAccounts, 2, func(m *model) string { return m.draft.Accounts.AdminPassword }},
		{StepAccounts, 4, func(m *model) string { return m.draft.Accounts.ConsolePassword }},
	}
	for _, tc := range steps {
		m := newModel(Options{Lang: ui.LangEN, GlyphUTF8: true}, cat, hw)
		m.view.Step = tc.step
		m.view.Field = tc.field
		if tc.step == StepNameTime && tc.field == 2 {
			m.draft.Identity.Timezone = ""
		}
		for _, r := range payload {
			var msg tea.KeyMsg
			if r == '\t' {
				continue
			}
			msg = tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}}
			out, _ := m.Update(msg)
			m = out.(*model)
		}
		got := tc.get(m)
		// Every character the field accepts arrives (no shortcut key swallows it);
		// address and name fields accept only their own characters.
		if want := filterTyped(payload, fieldCharset(tc.step, tc.field)); got != want {
			t.Fatalf("step %d field %d: stored %q, want %q", tc.step, tc.field, got, want)
		}
	}
}

func TestShortcutLettersTypedInTextField(t *testing.T) {
	hw := Hardware{NICCount: 2, NICs: []string{"ens3", "ens4"}}
	cat, _ := ui.LoadCatalog(ui.LangEN)
	m := newModel(Options{Lang: ui.LangEN}, cat, hw)
	m.view.Step = StepNameTime
	m.view.Field = 0
	for _, r := range "swg-lab01" {
		out, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
		m = out.(*model)
	}
	if m.draft.Identity.Hostname != "swg-lab01" {
		t.Fatalf("got %q", m.draft.Identity.Hostname)
	}
}

func TestTimezoneSuggestionsViaUpdate(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "Africa"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(root, "Africa", "Algiers"), []byte("TZif"), 0o644)
	_ = os.WriteFile(filepath.Join(root, "Africa", "Algiers.backup"), []byte("TZif"), 0o644)
	SetZoneinfoRootForTest(root)
	t.Cleanup(ResetZoneinfoRootForTest)

	hw := GoldenHardware()
	cat, _ := ui.LoadCatalog(ui.LangEN)
	m := newModel(Options{Lang: ui.LangEN}, cat, hw)
	m.view.Step = StepNameTime
	m.view.Field = 2
	m.draft.Identity.Timezone = ""
	for _, ch := range "Africa/Al" {
		out, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{ch}})
		m = out.(*model)
	}
	matches := SearchTimezones(m.draft.Identity.Timezone, 5)
	if len(matches) == 0 {
		t.Fatal("expected timezone suggestions")
	}
	out, _ := m.Update(tea.KeyMsg{Type: tea.KeyDown})
	m = out.(*model)
	if m.view.TzPickIndex < 0 {
		t.Fatal("down should select suggestion")
	}
	if !m.pickTimezoneIfFocused() {
		t.Fatal("expected pick from suggestion list")
	}
	if !strings.HasPrefix(m.draft.Identity.Timezone, "Africa/") {
		t.Fatalf("pick got %q", m.draft.Identity.Timezone)
	}
}

func TestTimezoneFullNameEnterAdvances(t *testing.T) {
	nametimeZoneinfo(t)

	cat, _ := ui.LoadCatalog(ui.LangEN)
	m := newModel(Options{Lang: ui.LangEN}, cat, GoldenHardware())
	m.view.Step = StepNameTime
	m.view.Field = 2
	m.draft.Identity.Hostname = "swg01"
	m.draft.Identity.AdminFQDN = "swg.example.test"
	m.draft.Identity.Timezone = ""
	for _, ch := range "Africa/Algiers" {
		m = typeRune(m, ch)
	}
	m = press(m, tea.KeyMsg{Type: tea.KeyEnter})
	if m.view.Step != StepAccounts {
		t.Fatalf("full tz Enter should advance to accounts; step=%d", m.view.Step)
	}
	if m.draft.Identity.Timezone != "Africa/Algiers" {
		t.Fatalf("timezone=%q", m.draft.Identity.Timezone)
	}
}

func nametimeZoneinfo(t *testing.T) {
	t.Helper()
	ResetZoneinfoRootForTest()
	if err := ValidateTimezone("Africa/Algiers"); err != nil {
		root := t.TempDir()
		if err := os.MkdirAll(filepath.Join(root, "Africa"), 0o755); err != nil {
			t.Fatal(err)
		}
		// Reuse a real zone file when the test host has zoneinfo but not Africa/Algiers in minimal roots.
		src := filepath.Join("/usr/share/zoneinfo", "Africa", "Algiers")
		data, rerr := os.ReadFile(src)
		if rerr != nil {
			t.Skip("Africa/Algiers not available for timezone tests")
		}
		if err := os.WriteFile(filepath.Join(root, "Africa", "Algiers"), data, 0o644); err != nil {
			t.Fatal(err)
		}
		SetZoneinfoRootForTest(root)
		t.Cleanup(ResetZoneinfoRootForTest)
	}
}

func TestTimezonePartialEnterThenAdvance(t *testing.T) {
	nametimeZoneinfo(t)

	cat, _ := ui.LoadCatalog(ui.LangEN)
	m := newModel(Options{Lang: ui.LangEN}, cat, GoldenHardware())
	m.view.Step = StepNameTime
	m.view.Field = 2
	m.draft.Identity.Hostname = "swg01"
	m.draft.Identity.AdminFQDN = "swg.example.test"
	m.draft.Identity.Timezone = ""
	for _, ch := range "Africa/Algi" {
		out, _ := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{ch}})
		m = out.(*model)
	}
	m = press(m, tea.KeyMsg{Type: tea.KeyEnter})
	if m.draft.Identity.Timezone != "Africa/Algiers" {
		t.Fatalf("first Enter should complete tz, got %q", m.draft.Identity.Timezone)
	}
	if m.view.Step != StepNameTime {
		t.Fatalf("first Enter should stay on nametime, step=%d", m.view.Step)
	}
	m = press(m, tea.KeyMsg{Type: tea.KeyEnter})
	if m.view.Step != StepAccounts {
		t.Fatalf("second Enter should advance, step=%d", m.view.Step)
	}
}

func TestTimezoneSingleMatchEnterWithoutDown(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "Africa"), 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(root, "Africa", "Algiers"), []byte("TZif"), 0o644)
	SetZoneinfoRootForTest(root)
	t.Cleanup(ResetZoneinfoRootForTest)

	cat, _ := ui.LoadCatalog(ui.LangEN)
	m := newModel(Options{Lang: ui.LangEN}, cat, GoldenHardware())
	m.view.Step = StepNameTime
	m.view.Field = 2
	m.draft.Identity.Timezone = "Africa/Algiers"
	if len(SearchTimezones(m.draft.Identity.Timezone, 5)) != 1 {
		t.Fatalf("precondition: one match, got %q", m.draft.Identity.Timezone)
	}
	m.view.TzPickIndex = -1
	out, _ := m.Update(tea.KeyMsg{Type: tea.KeyEnter})
	m = out.(*model)
	if m.draft.Identity.Timezone != "Africa/Algiers" {
		t.Fatalf("enter should pick sole match, got %q", m.draft.Identity.Timezone)
	}
}
