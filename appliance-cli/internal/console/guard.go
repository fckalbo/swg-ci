package console

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/modules"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
	tea "github.com/charmbracelet/bubbletea"
)

// Menu 5 "AI guard": the same switch as `amastan modules on|off ai_guard`, through
// modules.Switch (amastan-priv runtime-set and stack-restart). Nothing is offered on Lite.

// GuardView is the state of the "AI guard" page (menu 5).
type GuardView struct {
	Loaded  bool
	Lite    bool
	On      bool
	ReadErr string
	Armed   bool // T asks for confirmation; Y runs it
	Running bool
	Done    string
	Err     string
}

type guardDoneMsg struct {
	out string
	err error
}

func (m model) guardRunner() modules.Runner {
	if m.deps.ModulesRunner != nil {
		return m.deps.ModulesRunner
	}
	return modules.PrivRunner{}
}

func (m model) guardRoot() string {
	if m.deps.InstallRoot != "" {
		return m.deps.InstallRoot
	}
	return stackenv.InstallRoot()
}

// loadGuard reads the state (no side effects).
func (m *model) loadGuard() {
	v := &m.view.Guard
	st, err := modules.Status(m.guardRoot(), m.guardRunner())
	if err != nil {
		v.Loaded, v.ReadErr = false, err.Error()
		return
	}
	v.Loaded, v.ReadErr = true, ""
	v.Lite, v.On = st.Pack == "lite", st.On
}

func (m model) openGuard() (tea.Model, tea.Cmd) {
	m.view.Page = PageGuard
	m.view.Guard = GuardView{}
	m.loadGuard()
	return m, nil
}

// handleGuardKey owns every key on the page.
func (m model) handleGuardKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	v := &m.view.Guard
	if v.Running {
		return m, nil // the stack is restarting; leaving now would hide the result
	}
	switch msg.String() {
	case "ctrl+c":
		return m, tea.Quit
	case "esc":
		if v.Armed {
			v.Armed = false
			return m, nil
		}
		m.view.Page = PageHome
		m.view.Guard = GuardView{}
		return m, nil
	case "t", "T":
		v.Done, v.Err = "", ""
		if !m.unlocked() {
			v.Err, v.Armed = m.cat.T("console.guard.locked"), false
			return m, nil
		}
		if !v.Loaded || v.Lite {
			return m, nil // nothing to switch (Lite, or the state is unreadable)
		}
		v.Armed = true
		return m, nil
	case "y", "Y":
		if !v.Armed {
			return m, nil
		}
		return m.runGuard()
	}
	v.Armed = false // any other key (n included) cancels the confirmation
	return m, nil
}

func (m model) runGuard() (tea.Model, tea.Cmd) {
	v := &m.view.Guard
	v.Armed = false
	if !m.unlocked() {
		v.Err = m.cat.T("console.guard.locked")
		return m, nil
	}
	on := !v.On
	v.Running, v.Done, v.Err = true, "", ""
	r, root := m.guardRunner(), m.guardRoot()
	return m, func() tea.Msg {
		var out bytes.Buffer
		err := modules.Switch(root, r, modules.GuardID, on, &out)
		return guardDoneMsg{out: strings.TrimSpace(out.String()), err: err}
	}
}

func (m model) guardDone(msg guardDoneMsg) (tea.Model, tea.Cmd) {
	v := &m.view.Guard
	v.Running = false
	m.loadGuard()
	if msg.err != nil {
		v.Err = fmt.Sprintf(m.cat.T("console.guard.failed"), msg.err.Error())
		return m, nil
	}
	v.Done = msg.out
	return m, nil
}

func renderGuard(t ui.Theme, cat *ui.Catalog, vs ViewState) string {
	if cat == nil {
		cat = ui.DefaultCatalog()
	}
	v := vs.Guard
	g := ui.NewGrid(t)
	title := clipConsole(cat.T("frame.console_title")+cat.T("console.guard.title_suffix"), frameInnerWidth()-2)
	ui.DrawConsoleFrame(g, t, title)

	state, fg, hint := "", t.Text, ""
	switch {
	case v.ReadErr != "":
		state, fg = fmt.Sprintf(cat.T("console.guard.unknown"), v.ReadErr), t.Yellow
	case v.Lite:
		state = cat.T("console.guard.lite")
	case v.On:
		state, fg, hint = cat.T("console.guard.on"), t.Green, cat.T("console.guard.hint_off")
	default:
		state, hint = cat.T("console.guard.off"), cat.T("console.guard.hint_on")
	}
	row := 3
	for _, line := range wrapConsole(state, frameInnerWidth()-4, "") {
		putFramed(g, t, row, 3, line, fg, t.Background, true)
		row++
	}
	if hint != "" {
		putFramed(g, t, row, 3, hint, t.Dim, t.Background, false)
		row++
	}
	row++

	status, statusFG := "", t.Yellow
	switch {
	case v.Running:
		status = cat.T("console.guard.running")
	case v.Err != "":
		status, statusFG = v.Err, t.Red
	case v.Done != "":
		status, statusFG = v.Done, t.Green
	case v.Armed:
		status = cat.T("console.guard.confirm")
	case vs.Lock.Locked && v.Loaded && !v.Lite:
		status = cat.T("console.guard.locked")
	}
	for _, line := range wrapConsole(status, frameInnerWidth()-4, "") {
		if row >= footerDivider {
			break
		}
		putFramed(g, t, row, 3, line, statusFG, t.Background, v.Done != "" || v.Err != "")
		row++
	}

	drawHRule(g, t, footerDivider, "")
	if v.Loaded && !v.Lite {
		putFramed(g, t, footerTextRow, 3, cat.T("console.guard.keys"), t.Dim, t.Background, false)
	}
	putFramed(g, t, footerTextRow+1, 3, cat.T("console.guard.back"), t.Dim, t.Background, false)
	return g.Render(t)
}
