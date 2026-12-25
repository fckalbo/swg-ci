package console

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/sessionlock"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
	tea "github.com/charmbracelet/bubbletea"
)

type fakeModules struct {
	get      map[string]string
	sets     []string
	restarts int
	setErr   error
}

func (f *fakeModules) RuntimeGet(k string) (string, error) { return f.get[k], nil }
func (f *fakeModules) RuntimeSet(kv string) error {
	if f.setErr != nil {
		return f.setErr
	}
	f.sets = append(f.sets, kv)
	return nil
}
func (f *fakeModules) StackRestart() error { f.restarts++; return nil }

func guardRunner(pack, mods string) *fakeModules {
	return &fakeModules{get: map[string]string{
		"SWG_COMPOSE_CMD":           "docker compose compose/packs/" + pack + "-pack.yml",
		"AMASTAN_COMMUNITY_MODULES": mods,
		"ADMIN_UI_SCHEME":           "http", // W9-SEC1 R5: Setup always writes the scheme; http is what the builder guessed before (setup only).
	}}
}

func guardModel(t *testing.T, unlock bool, f *fakeModules) model {
	t.Helper()
	clock := &sessionlock.FakeClock{Current: time.Date(2026, 11, 24, 9, 0, 0, 0, time.UTC)}
	guard := sessionlock.NewGuard(clock, sessionlock.FakeAuthenticator{Password: "pw"}, sessionlock.StaticRecoveryVerifier{})
	if unlock {
		if res := guard.TryPassword(clock.Now(), "pw"); res != sessionlock.TryOK {
			t.Fatalf("unlock: %v", res)
		}
	}
	deps := Dependencies{SessionGuard: func() *sessionlock.Guard { return guard }, ModulesRunner: f, InstallRoot: repoRootForConsole(t)}
	m := newModel(Options{ColorMode: ui.ColorNone, Refresh: time.Hour}, ui.DefaultCatalog(), DisplayContext{MgmtIP: "10.0.2.15"}, deps)
	m.clock = clock
	m.collectInFlight = true
	m.view.Selected = 5
	m, _ = key(m, tea.KeyMsg{Type: tea.KeyEnter})
	if m.view.Page != PageGuard {
		t.Fatalf("menu 5 opened page %v", m.view.Page)
	}
	return m
}

// flat collapses the box drawing and the wrapping of an 80-column page.
func flat(s string) string {
	return strings.Join(strings.Fields(strings.NewReplacer("│", " ", "╰", " ", "╯", " ", "─", " ").Replace(s)), " ")
}

func letter(m model, r rune) (model, tea.Cmd) {
	return key(m, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
}

func TestGuardPageShowsOnOffAndLite(t *testing.T) {
	for _, c := range []struct {
		pack, mods string
		want       []string
		not        string
	}{
		{"community", "core,ai_guard", []string{"The AI guard is on.", "Press T to turn it off."}, "Press T to turn it on."},
		{"community", "core,dlp", []string{"The AI guard is off.", "Press T to turn it on."}, "Press T to turn it off."},
		{"lite", "", []string{"The AI guard is not included in Amastan Lite."}, "Press T"},
	} {
		out := guardModel(t, true, guardRunner(c.pack, c.mods)).View()
		for _, w := range c.want {
			if !strings.Contains(out, w) {
				t.Fatalf("%s/%s: missing %q:\n%s", c.pack, c.mods, w, out)
			}
		}
		if strings.Contains(out, c.not) {
			t.Fatalf("%s/%s: must not show %q:\n%s", c.pack, c.mods, c.not, out)
		}
	}
}

func TestGuardTThenYSwitches(t *testing.T) {
	f := guardRunner("community", "core,dlp")
	m := guardModel(t, true, f)
	m, cmd := letter(m, 't')
	if cmd != nil || !m.view.Guard.Armed || len(f.sets) != 0 {
		t.Fatal("T must only ask for confirmation")
	}
	// the 80-column page wraps the line: compare with the box drawing and padding collapsed
	if !strings.Contains(flat(m.View()), "This restarts the stack and pauses browsing for about a minute. Continue? [y/N]") {
		t.Fatalf("no confirmation:\n%s", m.View())
	}
	m, cmd = letter(m, 'y')
	if cmd == nil || !m.view.Guard.Running {
		t.Fatal("y must run the switch")
	}
	upd, _ := m.Update(cmd())
	m = upd.(model)
	if f.restarts != 1 || len(f.sets) != 3 || !strings.Contains(f.sets[0], "appliance-ai-guard.yml") {
		t.Fatalf("sets=%v restarts=%d", f.sets, f.restarts)
	}
	if !strings.Contains(flat(m.View()), "ai_guard is on. The stack is restarting; browsing pauses for about a minute.") {
		t.Fatalf("no result line:\n%s", m.View())
	}
}

func TestGuardTThenNChangesNothing(t *testing.T) {
	for _, k := range []tea.KeyMsg{{Type: tea.KeyRunes, Runes: []rune{'n'}}, {Type: tea.KeyEsc}, {Type: tea.KeyEnter}} {
		f := guardRunner("community", "core,dlp")
		m := guardModel(t, true, f)
		m, _ = letter(m, 't')
		m, cmd := key(m, k)
		if cmd != nil || m.view.Guard.Armed || m.view.Guard.Running || len(f.sets) != 0 || f.restarts != 0 {
			t.Fatalf("%v changed something", k)
		}
		if m, _ = letter(m, 'y'); m.view.Guard.Running || f.restarts != 0 {
			t.Fatal("y without T must do nothing")
		}
	}
}

func TestGuardLiteOffersNoSwitch(t *testing.T) {
	f := guardRunner("lite", "")
	m := guardModel(t, true, f)
	m, cmd := letter(m, 't')
	m, cmd2 := letter(m, 'y')
	if cmd != nil || cmd2 != nil || m.view.Guard.Armed || len(f.sets) != 0 || f.restarts != 0 {
		t.Fatal("Lite must offer no switch")
	}
}

func TestGuardNeedsUnlockAndShowsFailure(t *testing.T) {
	f := guardRunner("community", "core")
	m := guardModel(t, false, f)
	m, cmd := letter(m, 't')
	if cmd != nil || m.view.Guard.Armed || !strings.Contains(m.View(), "Unlock the console first") {
		t.Fatal("locked console must not arm")
	}
	f = guardRunner("community", "core")
	f.setErr = errors.New("priv said no")
	m = guardModel(t, true, f)
	m, _ = letter(m, 't')
	m, cmd = letter(m, 'y')
	upd, _ := m.Update(cmd())
	if out := upd.(model).View(); !strings.Contains(out, "Not done:") || f.restarts != 0 {
		t.Fatalf("no failure line or restarted:\n%s", out)
	}
}

func TestGuardAlreadyInStateDoesNotRestart(t *testing.T) {
	f := guardRunner("community", "core,ai_guard")
	// in state means all three keys agree (modules.InState): the overlay in the compose command, the enabled list
	f.get["SWG_COMPOSE_CMD"] += " -f compose/community/appliance-ai-guard.yml"
	f.get["SWG_MODULES_ENABLED"] = "core,ai_guard"
	m := guardModel(t, true, f)
	// the page offers "turn off", so force the stale case: state flipped under the page
	m.view.Guard.On = false
	m, _ = letter(m, 't')
	m, cmd := letter(m, 'y')
	upd, _ := m.Update(cmd())
	if f.restarts != 0 || len(f.sets) != 0 || !strings.Contains(flat(upd.(model).View()), "ai_guard is already on.") {
		t.Fatalf("sets=%v restarts=%d", f.sets, f.restarts)
	}
}

func repoRootForConsole(t *testing.T) string {
	t.Helper()
	root, err := stackenv.FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	return root
}
