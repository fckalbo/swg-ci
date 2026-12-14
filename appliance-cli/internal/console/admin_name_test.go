package console

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/sessionlock"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
	tea "github.com/charmbracelet/bubbletea"
)

func adminNameModel(t *testing.T, unlock bool, set func(string) error) (model, *sessionlock.Guard) {
	t.Helper()
	clock := &sessionlock.FakeClock{Current: time.Date(2026, 11, 24, 9, 0, 0, 0, time.UTC)}
	guard := sessionlock.NewGuard(clock, sessionlock.FakeAuthenticator{Password: "pw"}, sessionlock.StaticRecoveryVerifier{})
	if unlock {
		if res := guard.TryPassword(clock.Now(), "pw"); res != sessionlock.TryOK {
			t.Fatalf("unlock: %v", res)
		}
	}
	deps := Dependencies{SessionGuard: func() *sessionlock.Guard { return guard }, SetAdminName: set}
	ctx := DisplayContext{AdminName: "old.example.test", MgmtIP: "10.0.2.15", AdminUIURL: "https://old.example.test:8443"}
	m := newModel(Options{ColorMode: ui.ColorNone, Refresh: time.Hour}, ui.DefaultCatalog(), ctx, deps)
	m.clock = clock
	m.collectInFlight = true // no background status refresh in these tests
	m.view.Selected = 3
	upd, _ := m.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	m = upd.(model)
	if m.view.Page != PageAdminName || m.view.AdminName.Input != "old.example.test" {
		t.Fatalf("menu 3 did not open the page with the current name: page=%v input=%q", m.view.Page, m.view.AdminName.Input)
	}
	return m, guard
}

func key(m model, k tea.KeyMsg) (model, tea.Cmd) {
	upd, cmd := m.handleKey(k)
	return upd.(model), cmd
}

func typeName(t *testing.T, m model, s string) model {
	t.Helper()
	for _, r := range s {
		var cmd tea.Cmd
		m, cmd = key(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
		if cmd != nil {
			t.Fatalf("key %q triggered a command (quit?)", r)
		}
	}
	return m
}

func clearInput(m model) model {
	for range m.view.AdminName.Input {
		m, _ = key(m, tea.KeyMsg{Type: tea.KeyBackspace})
	}
	return m
}

func TestAdminNameNeedsTwoEntersAndTakesShortcutLetters(t *testing.T) {
	var got []string
	m, _ := adminNameModel(t, true, func(n string) error { got = append(got, n); return nil })
	m = clearInput(m)
	m = typeName(t, m, "Qlur-j.Corp.example")
	m, cmd := key(m, tea.KeyMsg{Type: tea.KeyEnter})
	if cmd != nil || !m.view.AdminName.Armed {
		t.Fatal("first Enter must only ask for confirmation")
	}
	if out := m.View(); !strings.Contains(out, "Press Enter again to apply") {
		t.Fatalf("no confirmation line:\n%s", out)
	}
	m, cmd = key(m, tea.KeyMsg{Type: tea.KeyEnter})
	if cmd == nil || !m.view.AdminName.Running {
		t.Fatal("second Enter must apply")
	}
	if _, c := key(m, tea.KeyMsg{Type: tea.KeyEsc}); c != nil || m.view.Page != PageAdminName {
		t.Fatal("keys must be ignored while applying")
	}
	upd, _ := m.Update(cmd())
	m = upd.(model)
	if len(got) != 1 || got[0] != "qlur-j.corp.example" {
		t.Fatalf("setter got %v", got)
	}
	if out := m.View(); !strings.Contains(out, "Done. Admin UI: https://qlur-j.corp.example:8443/") {
		t.Fatalf("no result line:\n%s", out)
	}
}

func TestAdminNameEmptyClearsTheName(t *testing.T) {
	var got []string
	m, _ := adminNameModel(t, true, func(n string) error { got = append(got, n); return nil })
	m = clearInput(m)
	m, _ = key(m, tea.KeyMsg{Type: tea.KeyEnter})
	m, cmd := key(m, tea.KeyMsg{Type: tea.KeyEnter})
	upd, _ := m.Update(cmd())
	m = upd.(model)
	if len(got) != 1 || got[0] != "" {
		t.Fatalf("setter got %v", got)
	}
	if out := m.View(); !strings.Contains(out, "Done. Admin UI: https://10.0.2.15:8443/") {
		t.Fatalf("no result line:\n%s", out)
	}
}

func TestAdminNameRefusesWhenLocked(t *testing.T) {
	m, _ := adminNameModel(t, false, func(string) error { t.Fatal("setter called while locked"); return nil })
	m = typeName(t, m, "x")
	if m.view.AdminName.Input != "old.example.test" {
		t.Fatalf("typed while locked: %q", m.view.AdminName.Input)
	}
	m, cmd := key(m, tea.KeyMsg{Type: tea.KeyEnter})
	m, cmd2 := key(m, tea.KeyMsg{Type: tea.KeyEnter})
	if cmd != nil || cmd2 != nil {
		t.Fatal("applied while locked")
	}
	if out := m.View(); !strings.Contains(out, "Unlock the console first") {
		t.Fatalf("no unlock hint:\n%s", out)
	}
}

func TestAdminNameRejectsBadNamesAndShowsFailures(t *testing.T) {
	m, _ := adminNameModel(t, true, func(string) error { return errors.New("name saved, but the restart failed: keycloak unhealthy") })
	m = clearInput(m)
	m = typeName(t, m, "swg..x")
	m, cmd := key(m, tea.KeyMsg{Type: tea.KeyEnter})
	if cmd != nil || m.view.AdminName.Armed || !strings.Contains(m.View(), "Use letters, digits and -") {
		t.Fatalf("bad name accepted:\n%s", m.View())
	}
	m = clearInput(m)
	m = typeName(t, m, "OLD.example.test.")
	if m, _ = key(m, tea.KeyMsg{Type: tea.KeyEnter}); !strings.Contains(m.View(), "already the Admin UI name") {
		t.Fatalf("unchanged name not reported:\n%s", m.View())
	}
	m = clearInput(m)
	m = typeName(t, m, "swg")
	m, _ = key(m, tea.KeyMsg{Type: tea.KeyEnter})
	m, cmd = key(m, tea.KeyMsg{Type: tea.KeyEnter})
	upd, _ := m.Update(cmd())
	m = upd.(model)
	if out := m.View(); !strings.Contains(out, "Not applied: name saved, but the restart failed: keycloak") {
		t.Fatalf("failure not shown:\n%s", out)
	}
}

func TestAdminNamePageFitsInFrench(t *testing.T) {
	fr, _ := ui.LoadCatalog(ui.LangFR)
	ctx := DisplayContext{MgmtIP: "192.168.100.100", AdminUIURL: "https://192.168.100.100:8443"}
	vs := ViewState{Page: PageAdminName, AdminName: AdminNameView{Armed: true}}
	out := RenderScreen(ui.NewThemeForMode(ui.ColorNone), fr, ctx, vs)
	for _, want := range []string{"aucun, IP de gestion (192.168.100.100)", "Entrée à nouveau pour appliquer", "fichier hosts"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
}
