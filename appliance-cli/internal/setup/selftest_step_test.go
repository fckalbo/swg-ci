package setup

import (
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/selftest"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
	tea "github.com/charmbracelet/bubbletea"
)

// B7.5: after apply the Self-test step runs the real self-test and shows it,
// not only the stack state line.
func TestSelfTestStepRunsAndShowsSelfTest(t *testing.T) {
	cat := ui.DefaultCatalog()
	m := newModel(Options{Lang: ui.LangEN, ColorMode: ui.ColorNone}, cat, GoldenHardware())
	m.draftPath = ""
	calls := 0
	m.runSelfTest = func() (selftest.Report, error) {
		calls++
		checks := []selftest.Check{
			{ID: "ST-01", Title: "Services", Status: selftest.Pass},
			{ID: "ST-07", Title: "Admin UI reachable", Status: selftest.Fail, Detail: "no answer at https://192.0.2.10:8443/"},
			{ID: "ST-12", Title: "Clock", Status: selftest.Warn, Detail: "NTP not synced"},
		}
		return selftest.Report{Version: 1, StartedAt: time.Now().UTC(), Summary: selftest.Summarize(checks), Checks: checks}, nil
	}
	_, cmd := m.Update(applyMsg{result: ApplyResult{StackActive: true, StackDetail: "amastan-stack.service started"}})
	if m.view.Step != StepDone || cmd == nil || !m.view.SelfTestRunning {
		t.Fatalf("step=%d running=%v cmd=%v", m.view.Step, m.view.SelfTestRunning, cmd != nil)
	}
	if !strings.Contains(m.View(), "Running the self-test") {
		t.Fatalf("running line missing:\n%s", m.View())
	}
	m.Update(cmd())
	if calls != 1 {
		t.Fatalf("self-test ran %d times", calls)
	}
	view := m.View()
	for _, want := range []string{"amastan-stack.service started", "Self-test: 1 PASS · 1 WARN · 1 FAIL", "FAIL ST-07 Admin UI reachable", "WARN ST-12 Clock"} {
		if !strings.Contains(view, want) {
			t.Fatalf("Self-test step missing %q:\n%s", want, view)
		}
	}
	if strings.Index(view, "FAIL ST-07") > strings.Index(view, "WARN ST-12") {
		t.Fatal("failures must be listed before warnings")
	}
	// R runs it again.
	_, cmd = m.handleKey(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'r'}})
	if cmd == nil {
		t.Fatal("R should re-run the self-test")
	}
	m.Update(cmd())
	if calls != 2 {
		t.Fatalf("calls=%d", calls)
	}
}
