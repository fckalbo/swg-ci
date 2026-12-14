package console

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/selftest"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/sessionlock"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
	tea "github.com/charmbracelet/bubbletea"
)

// B6.2: seats come from the rendered Goblin RAM cap and the runtime.env licence cap.
func TestSeatsShowEffectiveGoblinCap(t *testing.T) {
	root := t.TempDir()
	writeRuntimeEnv(t, root)
	deps := fixtureConsoleDeps(t, root)
	deps.GoblinEnvPath = writeGoblinEnv(t, root, "GOBLIN_INSTANCE_ID=goblin-appliance-01\nGOBLIN_MAX_SESSIONS=4\n")
	ctx := CollectContext(root, filepath.Join(root, "st"), deps, nil)
	if ctx.Seats != "4 remote browser sessions" {
		t.Fatalf("seats %q, want the RAM cap 4 (licence 10)", ctx.Seats)
	}
	home := stripANSI(RenderScreen(ui.NewThemeForMode(ui.ColorNone), ui.DefaultCatalog(), ctx, ViewState{Page: PageHome, Selected: 1}))
	if !strings.Contains(home, "Seats       4 remote browser sessions") {
		t.Fatalf("home screen seats line missing:\n%s", home)
	}
}

func TestSeatsLine(t *testing.T) {
	cat := ui.DefaultCatalog()
	cases := []struct {
		name            string
		runtime, goblin map[string]string
		want            string
	}{
		{"licence lower", map[string]string{"GOBLIN_LICENCE_MAX_SESSIONS": "3"}, map[string]string{"GOBLIN_MAX_SESSIONS": "8"}, "3 remote browser sessions"},
		{"no RAM", map[string]string{"GOBLIN_LICENCE_MAX_SESSIONS": "10"}, map[string]string{"GOBLIN_MAX_SESSIONS": "0"}, cat.T("console.seats.none")},
		{"goblin unreadable", map[string]string{"GOBLIN_LICENCE_MAX_SESSIONS": "10"}, nil, "up to 10 remote browser sessions"},
		{"nothing known", nil, nil, ""},
	}
	for _, c := range cases {
		if got := seatsLine(cat, c.runtime, c.goblin); got != c.want {
			t.Errorf("%s: got %q want %q", c.name, got, c.want)
		}
	}
}

// B6.4: the menu lists only entries that do something.
func TestMenuHasNoPlaceholders(t *testing.T) {
	items := Menu()
	if len(items) != 5 {
		t.Fatalf("menu has %d entries, want status, self-test, Admin UI name, support access, AI guard", len(items))
	}
	if items[0].Page != PageStatusDetail || items[1].Page != PageSelfTest || items[2].Page != PageAdminName || items[3].Page != PageSupport {
		t.Fatalf("menu pages %v %v %v %v", items[0].Page, items[1].Page, items[2].Page, items[3].Page)
	}
	cat := ui.DefaultCatalog()
	home := stripANSI(RenderScreen(ui.NewThemeForMode(ui.ColorNone), cat, fixtureContext(t), ViewState{Page: PageHome, Selected: 1}))
	for _, bad := range []string{"planned", "Reboot", "Certificates", "1–12"} {
		if strings.Contains(home, bad) {
			t.Fatalf("home screen still shows %q:\n%s", bad, home)
		}
	}
}

// B6.5: menu 2 runs the self-test and shows its result.
func TestRunSelfTestFromMenu(t *testing.T) {
	root := t.TempDir()
	writeRuntimeEnv(t, root)
	deps := fixtureConsoleDeps(t, root)
	var gotRoot, gotState string
	deps.RunSelfTest = func(r, s string) (selftest.Report, error) {
		gotRoot, gotState = r, s
		checks := []selftest.Check{
			{ID: "ST-01", Title: "Services", Status: selftest.Pass, Detail: "31 running"},
			{ID: "ST-07", Title: "Admin UI reachable", Status: selftest.Fail, Detail: "no answer at https://192.168.122.78:8443/", Fix: "amastan restart admin-ui"},
		}
		return selftest.Report{Version: 1, StartedAt: time.Date(2026, 11, 22, 9, 0, 0, 0, time.UTC), Layout: "lite", Summary: selftest.Summarize(checks), Checks: checks}, nil
	}
	deps.SessionGuard = func() *sessionlock.Guard { return nil }
	opts := Options{ColorMode: ui.ColorNone, Refresh: time.Hour, Root: root, StateDir: filepath.Join(root, "st")}
	m := newModel(opts, ui.DefaultCatalog(), CollectContext(root, opts.StateDir, deps, nil), deps)
	m.collectInFlight = false

	upd, _ := m.handleKey(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'2'}})
	m = upd.(model)
	upd, cmd := m.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	m = upd.(model)
	if m.view.Page != PageSelfTest || !m.view.SelfTest.Running || cmd == nil {
		t.Fatalf("enter on 2: page=%v running=%v cmd=%v", m.view.Page, m.view.SelfTest.Running, cmd != nil)
	}
	if !strings.Contains(m.View(), "Running self-test") {
		t.Fatal("running banner missing")
	}
	upd, _ = m.Update(cmd())
	m = upd.(model)
	if gotRoot != root || gotState != opts.StateDir {
		t.Fatalf("self-test ran with root=%q state=%q", gotRoot, gotState)
	}
	view := stripANSI(m.View())
	for _, want := range []string{"1 PASS · 0 WARN · 1 FAIL", "FAIL  ST-07", "fix: amastan restart admin-ui"} {
		if !strings.Contains(view, want) {
			t.Fatalf("self-test page missing %q:\n%s", want, view)
		}
	}
	if !m.collectInFlight {
		t.Fatal("home status should refresh after a self-test run")
	}
}

func TestDefaultDependenciesRunRealSelfTest(t *testing.T) {
	d := DefaultDependencies()
	if d.RunSelfTest == nil || d.GoblinEnvPath != "/etc/amastan/goblin/appliance.env" {
		t.Fatalf("defaults: runSelfTest=%v goblin=%q", d.RunSelfTest != nil, d.GoblinEnvPath)
	}
}

func TestSelfTestLinesWrapLongDetail(t *testing.T) {
	long := strings.Repeat("detail ", 30)
	rep := selftest.Report{Summary: map[string]int{"pass": 1}, Checks: []selftest.Check{{ID: "ST-01", Title: "Services", Status: "pass", Detail: long}}}
	lines := selfTestLines(rep)
	if len(lines) < 3 {
		t.Fatalf("expected wrapped lines, got %d", len(lines))
	}
	for _, l := range lines {
		if len([]rune(l)) > frameInnerWidth()-3 {
			t.Fatalf("line too long (%d): %q", len([]rune(l)), l)
		}
	}
}

// B6.3: the home screen shows the image version instead of "unavailable".
func TestHomeShowsImageVersion(t *testing.T) {
	home := stripANSI(RenderScreen(ui.NewThemeForMode(ui.ColorNone), ui.DefaultCatalog(), fixtureContext(t), ViewState{Page: PageHome, Selected: 1}))
	if !strings.Contains(home, "r1-rc14") {
		t.Fatalf("version missing:\n%s", home)
	}
}
