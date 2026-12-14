package setup

import (
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
	tea "github.com/charmbracelet/bubbletea"
)

type staticProbe struct{}

func (staticProbe) Check(Draft) ProbeResult {
	return ProbeResult{PingOK: true, DNSOK: true, UpdateOK: true, UpdatesOffline: true, Ran: true, Detail: "test"}
}

func press(m *model, msg tea.KeyMsg) *model {
	out, _ := m.Update(msg)
	return out.(*model)
}

func typeRune(m *model, r rune) *model {
	return press(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
}

func TestWizardWalkthroughUpdateToReview(t *testing.T) {
	applyFixtureEnv(t, t.TempDir())
	hw := GoldenHardware()
	cat, _ := ui.LoadCatalog(ui.LangEN)
	m := newModel(Options{Lang: ui.LangEN, GlyphUTF8: true}, cat, hw)
	m.probe = staticProbe{}
	for i, p := range Packs() {
		if p.ID == PackCommunityStandard {
			m.view.PackIndex = i
		}
	}

	m = press(m, tea.KeyMsg{Type: tea.KeyEnter})
	m = press(m, tea.KeyMsg{Type: tea.KeyEnter})
	m = press(m, tea.KeyMsg{Type: tea.KeyEnter})

	m.draft.EULAAccept = true
	m.draft.EULAAtEnd = true
	m.view.EULAAccept = true
	m = press(m, tea.KeyMsg{Type: tea.KeyEnter})

	m = press(m, tea.KeyMsg{Type: tea.KeyEnter})

	hostWant := "swg-lab01"
	m.view.Step = StepNetwork
	m.view.Field = 2
	for _, r := range "192.0.2.10/24" {
		m = typeRune(m, r)
	}
	m.view.Field = 4
	for _, r := range "192.0.2.11/24" {
		m = typeRune(m, r)
	}
	m.view.Field = 5
	for _, r := range "192.0.2.1" {
		m = typeRune(m, r)
	}
	m.view.Field = 6
	for _, r := range "192.0.2.53" {
		m = typeRune(m, r)
	}
	m.draft.Probe = staticProbe{}.Check(m.draft)
	m.view.ProbeAck = true
	m.view.LastProbeKey = m.networkProbeKey()
	m = press(m, tea.KeyMsg{Type: tea.KeyEnter})

	m.view.Step = StepNameTime
	m.view.Field = 0
	for _, r := range hostWant {
		m = typeRune(m, r)
	}
	m.view.Field = 1
	for _, r := range "swg.example.test" {
		m = typeRune(m, r)
	}
	m.view.Field = 2
	m.draft.Identity.Timezone = "UTC"
	m = press(m, tea.KeyMsg{Type: tea.KeyEnter})

	userWant := "it.admin"
	adminPW := "Very-Strong-Pass-91"
	consolePW := "Console-Pass-Other-77"
	m.view.Step = StepAccounts
	m.view.Field = 0
	for _, r := range userWant {
		m = typeRune(m, r)
	}
	m.view.Field = 1
	for _, r := range "soc@example.test" {
		m = typeRune(m, r)
	}
	m.view.Field = 2
	for _, r := range adminPW {
		m = typeRune(m, r)
	}
	m.view.Field = 3
	for _, r := range adminPW {
		m = typeRune(m, r)
	}
	m.view.Field = 4
	for _, r := range consolePW {
		m = typeRune(m, r)
	}
	m.view.Field = 5
	for _, r := range consolePW {
		m = typeRune(m, r)
	}
	m = press(m, tea.KeyMsg{Type: tea.KeyEnter})

	m.draft.Storage.DataDisk = "/dev/sdb"
	m.draft.Storage.DiskEncAck = true
	m.draft.Directory.Skipped = true
	m.draft.Alerts.Skipped = true
	m.draft.Traffic.FailMode = "closed"
	m.view.Step = StepReview

	if m.draft.Identity.Hostname != hostWant {
		t.Fatalf("hostname %q", m.draft.Identity.Hostname)
	}
	if m.draft.Accounts.AdminUser != userWant {
		t.Fatalf("user %q", m.draft.Accounts.AdminUser)
	}
	if m.draft.Accounts.AdminPassword != adminPW {
		t.Fatalf("admin pw %q", m.draft.Accounts.AdminPassword)
	}
	if m.draft.Accounts.ConsolePassword != consolePW {
		t.Fatalf("console pw %q", m.draft.Accounts.ConsolePassword)
	}
	if issues := CollectApplyIssues(m.draft); len(issues) > 0 {
		t.Fatalf("apply issues: %+v", issues)
	}
	if !DraftReadyForApply(m.draft) {
		t.Fatal("draft should be ready for apply")
	}
}
