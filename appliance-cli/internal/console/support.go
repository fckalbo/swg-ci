package console

import (
	"fmt"
	"os/exec"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/breakglass"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

// Menu 4 "Support access": the vendor break-glass window (docs/ops/breakglass.md).
// The customer reads the appliance ID to support, installs the signed bundle
// support sends from a USB stick, and closes the window early.

// BreakglassBin is the installed break-glass tool (015-build-amastan-cli.sh).
const BreakglassBin = "/usr/local/bin/amastan-breakglass"

// SupportAction is the pending action on the Support access page.
type SupportAction int

const (
	SupportNone SupportAction = iota
	SupportInstallUSB
	SupportClose
)

// SupportView is the state of the "Support access" page (menu 4).
type SupportView struct {
	ApplianceID string // "" = not created yet
	Open        bool
	Until       string // RFC3339 not_after while open
	CaseID      string
	ReadErr     string
	Armed       SupportAction // first key asks for confirmation; Enter runs it
	Running     SupportAction
	Done        string
	Err         string
}

type supportDoneMsg struct {
	action SupportAction
	err    error
}

// runBreakglass runs `amastan-breakglass <verb>` and returns its last error line.
func runBreakglass(verb string) error {
	out, err := exec.Command(BreakglassBin, verb).CombinedOutput() //nolint:gosec // fixed binary and verb
	if err != nil {
		if msg := lastLine(string(out)); msg != "" {
			return fmt.Errorf("%s", msg)
		}
		return err
	}
	return nil
}

func defaultSupportInstallUSB() error { return runBreakglass("install-usb") }
func defaultSupportClose() error      { return runBreakglass("revoke") }

func defaultApplianceID() string {
	id, _ := identity.Read(identity.Path)
	return id
}

// loadSupport refreshes the page from disk (no side effects: the expiry timer
// and boot check close windows, not the console).
func (m *model) loadSupport() {
	v := &m.view.Support
	readID := m.deps.ApplianceID
	if readID == nil {
		readID = defaultApplianceID
	}
	v.ApplianceID = readID()
	read := m.deps.SupportStatus
	if read == nil {
		read = breakglass.ReadStatus
	}
	rep, err := read(m.clock.Now())
	if err != nil {
		v.ReadErr = err.Error()
		v.Open, v.Until, v.CaseID = false, "", ""
		return
	}
	v.ReadErr = ""
	v.Open, v.Until, v.CaseID = rep.Active, rep.NotAfter, rep.CaseID
}

func (m model) openSupport() (tea.Model, tea.Cmd) {
	m.view.Page = PageSupport
	m.view.Support = SupportView{}
	m.loadSupport()
	return m, nil
}

// handleSupportKey owns every key on the page.
func (m model) handleSupportKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	v := &m.view.Support
	if v.Running != SupportNone {
		return m, nil // a step is running; leaving now would hide the result
	}
	switch msg.String() {
	case "ctrl+c", "q":
		return m, tea.Quit
	case "esc":
		if v.Armed != SupportNone {
			v.Armed = SupportNone
			return m, nil
		}
		m.view.Page = PageHome
		m.view.Support = SupportView{}
		return m, nil
	case "i", "I":
		return m.armSupport(SupportInstallUSB)
	case "c", "C":
		return m.armSupport(SupportClose)
	case "enter":
		return m.runSupport()
	}
	return m, nil
}

func (m model) armSupport(a SupportAction) (tea.Model, tea.Cmd) {
	v := &m.view.Support
	v.Done, v.Err = "", ""
	if !m.unlocked() {
		v.Err, v.Armed = m.cat.T("console.support.locked"), SupportNone
		return m, nil
	}
	switch {
	case a == SupportInstallUSB && v.Open:
		v.Err = m.cat.T("console.support.already_open")
		return m, nil
	case a == SupportInstallUSB && v.ApplianceID == "":
		v.Err = m.cat.T("console.support.no_id")
		return m, nil
	case a == SupportClose && !v.Open:
		v.Err = m.cat.T("console.support.not_open")
		return m, nil
	}
	v.Armed = a
	return m, nil
}

func (m model) runSupport() (tea.Model, tea.Cmd) {
	v := &m.view.Support
	a := v.Armed
	if a == SupportNone {
		return m, nil
	}
	if !m.unlocked() {
		v.Err, v.Armed = m.cat.T("console.support.locked"), SupportNone
		return m, nil
	}
	v.Armed, v.Running, v.Done, v.Err = SupportNone, a, "", ""
	run := m.deps.SupportInstallUSB
	if a == SupportClose {
		run = m.deps.SupportClose
		if run == nil {
			run = defaultSupportClose
		}
	} else if run == nil {
		run = defaultSupportInstallUSB
	}
	return m, func() tea.Msg { return supportDoneMsg{action: a, err: run()} }
}

func (m model) supportDone(msg supportDoneMsg) (tea.Model, tea.Cmd) {
	v := &m.view.Support
	v.Running = SupportNone
	m.loadSupport()
	if msg.err != nil {
		v.Err = fmt.Sprintf(m.cat.T("console.support.failed"), msg.err.Error())
		return m, nil
	}
	if msg.action == SupportClose {
		v.Done = m.cat.T("console.support.closed_done")
	} else {
		v.Done = fmt.Sprintf(m.cat.T("console.support.opened_done"), supportSSHTarget(m.ctx.MgmtIP))
	}
	return m, nil
}

func supportSSHTarget(mgmtIP string) string {
	if mgmtIP == "" {
		return breakglass.SupportSSHUser
	}
	return breakglass.SupportSSHUser + "@" + mgmtIP
}

// formatUntil prints not_after in UTC, as the bundle states it.
func formatUntil(rfc3339 string) string {
	ts, err := time.Parse(time.RFC3339, rfc3339)
	if err != nil {
		return rfc3339
	}
	return ts.UTC().Format("2006-01-02 15:04 UTC")
}

func renderSupport(t ui.Theme, cat *ui.Catalog, ctx DisplayContext, vs ViewState) string {
	if cat == nil {
		cat = ui.DefaultCatalog()
	}
	v := vs.Support
	g := ui.NewGrid(t)
	title := clipConsole(cat.T("frame.console_title")+cat.T("console.support.title_suffix"), frameInnerWidth()-2)
	ui.DrawConsoleFrame(g, t, title)

	id := v.ApplianceID
	if id == "" {
		id = cat.T("console.support.id_none")
	}
	supportRow(g, t, 2, cat.T("console.support.id"), id, t.White, v.ApplianceID != "")

	state, stateFG := cat.T("console.support.state_closed"), t.Green
	switch {
	case v.ReadErr != "":
		state, stateFG = fmt.Sprintf(cat.T("console.support.state_unknown"), v.ReadErr), t.Yellow
	case v.Open:
		state, stateFG = fmt.Sprintf(cat.T("console.support.state_open"), formatUntil(v.Until)), t.Yellow
		if v.CaseID != "" {
			state += " · " + v.CaseID
		}
	}
	supportRow(g, t, 3, cat.T("console.support.state"), state, stateFG, v.Open)
	if v.Open {
		supportRow(g, t, 4, cat.T("console.support.login"), "ssh "+supportSSHTarget(ctx.MgmtIP), t.Text, false)
	}

	row := 6
	for _, key := range []string{"console.support.hint1", "console.support.hint2", "console.support.hint3"} {
		for _, line := range wrapConsole(cat.T(key), frameInnerWidth()-4, "") {
			putFramed(g, t, row, 3, line, t.Dim, t.Background, false)
			row++
		}
	}
	// F-110: point operators at the supported post-Setup address-change path.
	for _, line := range wrapConsole(
		"After Setup, change the management or data address from the support menu: change-mgmt-address / change-data-address (IPv4 CIDR).",
		frameInnerWidth()-4, "",
	) {
		putFramed(g, t, row, 3, line, t.Dim, t.Background, false)
		row++
	}
	row++

	status, statusFG := "", t.Yellow
	switch {
	case v.Running == SupportInstallUSB:
		status = cat.T("console.support.running_install")
	case v.Running == SupportClose:
		status = cat.T("console.support.running_close")
	case v.Err != "":
		status, statusFG = v.Err, t.Red
	case v.Done != "":
		status, statusFG = v.Done, t.Green
	case v.Armed == SupportInstallUSB:
		status = cat.T("console.support.confirm_install")
	case v.Armed == SupportClose:
		status = cat.T("console.support.confirm_close")
	case vs.Lock.Locked:
		status = cat.T("console.support.locked")
	}
	for _, line := range wrapConsole(status, frameInnerWidth()-4, "") {
		if row >= footerDivider {
			break
		}
		putFramed(g, t, row, 3, line, statusFG, t.Background, v.Done != "" || v.Err != "")
		row++
	}

	drawHRule(g, t, footerDivider, "")
	putFramed(g, t, footerTextRow, 3, cat.T("console.support.keys"), t.Dim, t.Background, false)
	putFramed(g, t, footerTextRow+1, 3, cat.T("console.support.back"), t.Dim, t.Background, false)
	return g.Render(t)
}

// supportLabelWidth fits "Appliance ID" / "ID appliance" plus a gap.
const supportLabelWidth = 15

func supportRow(g *ui.Grid, t ui.Theme, row int, label, value string, fg lipgloss.Color, bold bool) {
	putFramed(g, t, row, 3, clipLabel(label, supportLabelWidth-1), t.Muted, t.Background, false)
	putFramed(g, t, row, 3+supportLabelWidth, clipConsole(value, frameInnerWidth()-supportLabelWidth-4), fg, t.Background, bold)
}
