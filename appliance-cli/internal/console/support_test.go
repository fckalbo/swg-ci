package console

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/breakglass"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/sessionlock"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
	tea "github.com/charmbracelet/bubbletea"
)

type fakeSupport struct {
	open     bool
	calls    []string
	failWith error
}

func (f *fakeSupport) status(time.Time) (*breakglass.StatusReport, error) {
	if !f.open {
		return &breakglass.StatusReport{Summary: "inactive"}, nil
	}
	return &breakglass.StatusReport{Active: true, CaseID: "SUP-42", NotAfter: "2026-11-25T18:00:00Z"}, nil
}

func (f *fakeSupport) install() error {
	f.calls = append(f.calls, "install-usb")
	if f.failWith != nil {
		return f.failWith
	}
	f.open = true
	return nil
}

func (f *fakeSupport) close() error {
	f.calls = append(f.calls, "revoke")
	f.open = false
	return nil
}

func supportModel(t *testing.T, unlock bool, f *fakeSupport, id string) model {
	t.Helper()
	clock := &sessionlock.FakeClock{Current: time.Date(2026, 11, 24, 9, 0, 0, 0, time.UTC)}
	guard := sessionlock.NewGuard(clock, sessionlock.FakeAuthenticator{Password: "pw"}, sessionlock.StaticRecoveryVerifier{})
	if unlock {
		if res := guard.TryPassword(clock.Now(), "pw"); res != sessionlock.TryOK {
			t.Fatalf("unlock: %v", res)
		}
	}
	deps := Dependencies{
		SessionGuard:      func() *sessionlock.Guard { return guard },
		ApplianceID:       func() string { return id },
		SupportStatus:     f.status,
		SupportInstallUSB: f.install,
		SupportClose:      f.close,
	}
	ctx := DisplayContext{MgmtIP: "10.0.2.15"}
	m := newModel(Options{ColorMode: ui.ColorNone, Refresh: time.Hour}, ui.DefaultCatalog(), ctx, deps)
	m.clock = clock
	m.collectInFlight = true
	m.view.Selected = 4
	m, _ = key(m, tea.KeyMsg{Type: tea.KeyEnter})
	if m.view.Page != PageSupport {
		t.Fatalf("menu 4 opened page %v", m.view.Page)
	}
	return m
}

func runCmd(t *testing.T, m model, cmd tea.Cmd) model {
	t.Helper()
	if cmd == nil {
		t.Fatal("expected a command")
	}
	upd, _ := m.Update(cmd())
	return upd.(model)
}

func TestSupportPageShowsIDAndInstallsFromUSB(t *testing.T) {
	f := &fakeSupport{}
	m := supportModel(t, true, f, "dep-0123456789abcdef")
	out := m.View()
	for _, want := range []string{"Appliance ID", "dep-0123456789abcdef", "Closed", "USB stick"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q:\n%s", want, out)
		}
	}
	m, cmd := key(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'i'}})
	if cmd != nil || m.view.Support.Armed != SupportInstallUSB {
		t.Fatal("I must only ask for confirmation")
	}
	m, cmd = key(m, tea.KeyMsg{Type: tea.KeyEnter})
	if m.view.Support.Running != SupportInstallUSB {
		t.Fatal("Enter must run the install")
	}
	m = runCmd(t, m, cmd)
	if strings.Join(f.calls, ",") != "install-usb" {
		t.Fatalf("calls=%v", f.calls)
	}
	out = m.View()
	for _, want := range []string{"Open until 2026-11-25 18:00 UTC", "SUP-42", "ssh amastan-support@10.0.2.15"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q after install:\n%s", want, out)
		}
	}
	// Close: C then Enter.
	m, _ = key(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
	m, cmd = key(m, tea.KeyMsg{Type: tea.KeyEnter})
	m = runCmd(t, m, cmd)
	if strings.Join(f.calls, ",") != "install-usb,revoke" || m.view.Support.Open {
		t.Fatalf("calls=%v open=%v", f.calls, m.view.Support.Open)
	}
	if !strings.Contains(m.View(), "Support access is closed.") {
		t.Fatalf("no closed line:\n%s", m.View())
	}
}

func TestSupportPageNeedsUnlock(t *testing.T) {
	f := &fakeSupport{}
	m := supportModel(t, false, f, "dep-0123456789abcdef")
	m, cmd := key(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'i'}})
	m, cmd2 := key(m, tea.KeyMsg{Type: tea.KeyEnter})
	if cmd != nil || cmd2 != nil || len(f.calls) != 0 {
		t.Fatalf("locked console ran %v", f.calls)
	}
	if !strings.Contains(m.View(), "Unlock the console first") {
		t.Fatalf("no unlock hint:\n%s", m.View())
	}
}

func TestSupportPageRefusesWithoutIDAndShowsErrors(t *testing.T) {
	f := &fakeSupport{}
	m := supportModel(t, true, f, "")
	if !strings.Contains(m.View(), "not created yet") {
		t.Fatalf("no missing-id line:\n%s", m.View())
	}
	m, _ = key(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'i'}})
	if m.view.Support.Armed != SupportNone || m.view.Support.Err == "" {
		t.Fatal("install without an appliance id must be refused")
	}

	f = &fakeSupport{failWith: errors.New("wrong-appliance-id")}
	m = supportModel(t, true, f, "dep-0123456789abcdef")
	m, _ = key(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'i'}})
	m, cmd := key(m, tea.KeyMsg{Type: tea.KeyEnter})
	m = runCmd(t, m, cmd)
	if !strings.Contains(m.View(), "Not done: wrong-appliance-id") {
		t.Fatalf("no failure line:\n%s", m.View())
	}
	// Close when nothing is open is refused, Esc goes home.
	m, _ = key(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'c'}})
	if m.view.Support.Armed != SupportNone {
		t.Fatal("close armed while closed")
	}
	m, _ = key(m, tea.KeyMsg{Type: tea.KeyEsc})
	if m.view.Page != PageHome {
		t.Fatalf("esc: page %v", m.view.Page)
	}
}
