package console

import (
	"fmt"
	"os/exec"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/plan"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
	tea "github.com/charmbracelet/bubbletea"
)

// AdminNameView is the state of the "Admin UI name" page (menu 3).
type AdminNameView struct {
	Input   string
	Armed   bool // the first Enter asks for confirmation; the second applies
	Running bool
	Done    string // success line
	Err     string
}

type adminNameDoneMsg struct {
	name string
	err  error
}

// SetAdminName runs `amastan-priv admin-name-set NAME` ("-" removes the name).
// The console runs as root on tty1, like Setup.
func SetAdminName(name string) error {
	arg := name
	if arg == "" {
		arg = priv.AdminNameClear
	}
	out, err := exec.Command(plan.ResolvePrivBin(), priv.VerbAdminNameSet, arg).CombinedOutput() //nolint:gosec // fixed verb, validated name
	if err != nil {
		if msg := lastLine(string(out)); msg != "" {
			return fmt.Errorf("%s", msg)
		}
		return err
	}
	return nil
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

// adminNameChar is what a host name may contain; other keys are ignored.
func adminNameChar(r rune) bool {
	return r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-'
}

func (m model) openAdminName() (tea.Model, tea.Cmd) {
	m.view.Page = PageAdminName
	m.view.AdminName = AdminNameView{Input: m.ctx.AdminName}
	return m, nil
}

func (m model) unlocked() bool {
	return m.guard != nil && m.guard.IsUnlocked(m.clock.Now())
}

// handleAdminNameKey owns every key on the page: letters such as q, l, u and r
// are part of a name here, not shortcuts.
func (m model) handleAdminNameKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	v := &m.view.AdminName
	if v.Running {
		return m, nil // the stack is restarting; leaving now would hide the result
	}
	switch msg.Type {
	case tea.KeyCtrlC:
		return m, tea.Quit
	case tea.KeyEsc:
		m.view.Page = PageHome
		m.view.AdminName = AdminNameView{}
		return m, nil
	case tea.KeyBackspace:
		if !m.unlocked() {
			v.Err = m.cat.T("console.admin_name.locked")
			return m, nil
		}
		if r := []rune(v.Input); len(r) > 0 {
			v.Input = string(r[:len(r)-1])
		}
		v.Armed, v.Done, v.Err = false, "", ""
		return m, nil
	case tea.KeyRunes:
		if !m.unlocked() {
			v.Err = m.cat.T("console.admin_name.locked")
			return m, nil
		}
		for _, r := range msg.Runes {
			if adminNameChar(r) && len(v.Input) < 253 {
				v.Input += string(r)
			}
		}
		v.Armed, v.Done, v.Err = false, "", ""
		return m, nil
	case tea.KeyEnter:
		return m.submitAdminName()
	}
	return m, nil
}

func (m model) submitAdminName() (tea.Model, tea.Cmd) {
	v := &m.view.AdminName
	if !m.unlocked() {
		v.Err = m.cat.T("console.admin_name.locked")
		return m, nil
	}
	name := strings.TrimSpace(v.Input)
	if name != "" && !stackenv.ValidAdminName(name) {
		v.Err, v.Armed = m.cat.T("console.admin_name.invalid"), false
		return m, nil
	}
	name = stackenv.NormalizeAdminName(name)
	if name == stackenv.NormalizeAdminName(m.ctx.AdminName) {
		v.Err, v.Armed = m.cat.T("console.admin_name.unchanged"), false
		return m, nil
	}
	if !v.Armed {
		v.Armed, v.Err, v.Done = true, "", ""
		return m, nil
	}
	v.Armed, v.Running, v.Err, v.Done = false, true, "", ""
	set := m.deps.SetAdminName
	if set == nil {
		set = SetAdminName
	}
	return m, func() tea.Msg { return adminNameDoneMsg{name: name, err: set(name)} }
}

func (m model) adminNameDone(msg adminNameDoneMsg) (tea.Model, tea.Cmd) {
	v := &m.view.AdminName
	v.Running = false
	if msg.err != nil {
		v.Err = fmt.Sprintf(m.cat.T("console.admin_name.failed"), msg.err.Error())
		return m, nil
	}
	m.ctx.AdminName = msg.name
	v.Input = msg.name
	host := msg.name
	if host == "" {
		host = m.ctx.MgmtIP
	}
	v.Done = fmt.Sprintf(m.cat.T("console.admin_name.done"), "https://"+host+":8443/")
	if !m.collectInFlight {
		m.collectInFlight = true
		return m, m.collectCmd()
	}
	return m, nil
}

func renderAdminName(t ui.Theme, cat *ui.Catalog, ctx DisplayContext, vs ViewState) string {
	if cat == nil {
		cat = ui.DefaultCatalog()
	}
	v := vs.AdminName
	g := ui.NewGrid(t)
	title := clipConsole(cat.T("frame.console_title")+cat.T("console.admin_name.title_suffix"), frameInnerWidth()-2)
	ui.DrawConsoleFrame(g, t, title)

	current := ctx.AdminName
	if current == "" {
		current = cat.T("console.admin_name.none")
		if ctx.MgmtIP != "" {
			current += " (" + ctx.MgmtIP + ")"
		}
	}
	putAt(g, t, 2, cat.T("console.admin_name.current"), current)
	putAt(g, t, 3, cat.T("console.admin_name.address"), ctx.AdminUIURL)

	const inputRow = 5
	locked := vs.Lock.Locked
	if !locked {
		g.FillRect(inputRow, 2, frameInnerWidth()-1, t.Selection)
	}
	value := v.Input
	fg := t.Text
	if !locked && !v.Running {
		value += t.FieldCursor()
		fg = t.White
	}
	putFramed(g, t, inputRow, 3, clipLabel(cat.T("console.admin_name.new"), labelWidth), t.Muted, t.Background, false)
	putFramed(g, t, inputRow, 3+labelWidth, clipConsole(value, frameInnerWidth()-labelWidth-4), fg, t.Background, !locked)

	row := inputRow + 2
	for _, key := range []string{"console.admin_name.hint1", "console.admin_name.hint2", "console.admin_name.hint3"} {
		for _, line := range wrapConsole(cat.T(key), frameInnerWidth()-4, "") {
			putFramed(g, t, row, 3, line, t.Dim, t.Background, false)
			row++
		}
	}
	row++

	status, statusFG := "", t.Yellow
	switch {
	case v.Running:
		status = cat.T("console.admin_name.running")
	case v.Err != "":
		status, statusFG = v.Err, t.Red
	case v.Done != "":
		status, statusFG = v.Done, t.Green
	case locked:
		status = cat.T("console.admin_name.locked")
	case v.Armed:
		status = cat.T("console.admin_name.confirm")
	}
	for _, line := range wrapConsole(status, frameInnerWidth()-4, "") {
		if row >= footerDivider {
			break
		}
		putFramed(g, t, row, 3, line, statusFG, t.Background, v.Done != "" || v.Err != "")
		row++
	}

	drawHRule(g, t, footerDivider, "")
	putFramed(g, t, footerTextRow, 3, cat.T("console.admin_name.keys"), t.Dim, t.Background, false)
	putFramed(g, t, footerTextRow+1, 3, cat.T("console.admin_name.back"), t.Dim, t.Background, false)
	return g.Render(t)
}

func putAt(g *ui.Grid, t ui.Theme, row int, label, value string) {
	putFramed(g, t, row, 3, clipLabel(label, labelWidth), t.Muted, t.Background, false)
	putFramed(g, t, row, 3+labelWidth, clipConsole(value, frameInnerWidth()-labelWidth-4), t.Text, t.Background, false)
}
