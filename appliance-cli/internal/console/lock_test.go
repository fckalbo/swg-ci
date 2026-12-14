package console

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/sessionlock"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
	tea "github.com/charmbracelet/bubbletea"
)

func TestInteractiveUnlockPassword(t *testing.T) {
	clock := &sessionlock.FakeClock{Current: time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)}
	guard := sessionlock.NewGuard(clock, sessionlock.FakeAuthenticator{Password: "console-secret"}, sessionlock.StaticRecoveryVerifier{})
	root := t.TempDir()
	writeRuntimeEnv(t, root)
	deps := fixtureConsoleDeps(t, root)
	deps.SessionGuard = func() *sessionlock.Guard { return guard }

	opts := Options{ColorMode: ui.ColorNone, Refresh: time.Hour, Root: root, StateDir: filepath.Join(root, "st")}
	cat := ui.DefaultCatalog()
	ctx := CollectContext(root, opts.StateDir, deps, nil)
	m := newModel(opts, cat, ctx, deps)
	m.clock = clock

	upd, _ := m.handleKey(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'u'}})
	m = upd.(model)
	if m.view.Page != PageUnlockPassword {
		t.Fatalf("page %v", m.view.Page)
	}
	m.view.Secret = "console-secret"
	upd, _ = m.submitUnlock()
	m = upd.(model)
	if !guard.IsUnlocked(clock.Now()) {
		t.Fatal("expected unlocked")
	}
	if m.view.Page != PageHome {
		t.Fatalf("page %v", m.view.Page)
	}
}

func TestRenderUnlockedFooter(t *testing.T) {
	cat := ui.DefaultCatalog()
	theme := ui.NewThemeForMode(ui.ColorNone)
	ctx := fixtureContext(t)
	out := RenderScreen(theme, cat, ctx, ViewState{
		Page: PageHome, Selected: 1,
		Lock: sessionlock.DisplaySnapshot{Locked: false},
	})
	if !strings.Contains(out, cat.T("console.unlocked.line1")) {
		t.Fatalf("missing unlocked banner")
	}
}
