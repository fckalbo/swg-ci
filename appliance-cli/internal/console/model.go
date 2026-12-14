package console

import (
	"context"
	"errors"
	"io"
	"strconv"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/selftest"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/sessionlock"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
	tea "github.com/charmbracelet/bubbletea"
)

type model struct {
	opts            Options
	theme           ui.Theme
	cat             *ui.Catalog
	deps            Dependencies
	ctx             DisplayContext
	view            ViewState
	digitBuf        string
	collectInFlight bool
	guard           *sessionlock.Guard
	clock           sessionlock.Clock
	width           int
	height          int
}

func newModel(opts Options, cat *ui.Catalog, ctx DisplayContext, deps Dependencies) model {
	guardFn := deps.SessionGuard
	if guardFn == nil {
		guardFn = defaultSessionGuard
	}
	return model{
		opts:            opts,
		theme:           ui.NewThemeForMode(opts.ColorMode),
		cat:             cat,
		deps:            deps,
		ctx:             ctx,
		view:            ViewState{Page: PageHome, Selected: 1},
		collectInFlight: true,
		guard:           guardFn(),
		clock:           sessionlock.SystemClock{},
	}
}

func (m model) Init() tea.Cmd {
	return tea.Batch(m.collectCmd(), tickRefresh(m.opts.Refresh), tea.EnterAltScreen)
}

type refreshMsg struct{}

type collectDoneMsg struct {
	ctx      DisplayContext
	timedOut bool
}

func tickRefresh(d time.Duration) tea.Cmd {
	return tea.Tick(d, func(time.Time) tea.Msg { return refreshMsg{} })
}

func (m model) collectCmd() tea.Cmd {
	root, stateDir := m.opts.Root, m.opts.StateDir
	deps := m.deps
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), CollectTimeout)
		defer cancel()
		dc := CollectContext(root, stateDir, deps, ctx)
		if err := ctx.Err(); errors.Is(err, context.DeadlineExceeded) {
			return collectDoneMsg{timedOut: true}
		}
		return collectDoneMsg{ctx: dc}
	}
}

func runInteractive(m model, stdout io.Writer) (int, error) {
	prog := tea.NewProgram(m, tea.WithOutput(stdout))
	final, err := prog.Run()
	if err != nil {
		return 3, err
	}
	if _, ok := final.(model); ok {
		return 0, nil
	}
	return 0, nil
}

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		return m.handleKey(msg)
	case collectDoneMsg:
		m.collectInFlight = false
		if msg.timedOut {
			m.ctx.Stale = true
			m.ctx.StatusUnavailable = true
			return m, nil
		}
		m.ctx = msg.ctx
		m.ctx.Stale = false
		m.ctx.StatusUnavailable = false
		return m, nil
	case refreshMsg:
		if m.guard != nil {
			m.guard.ApplyIdleLock(m.clock.Now())
		}
		if m.view.Page == PageSupport && m.view.Support.Running == SupportNone {
			m.loadSupport() // the window may have closed (timer) or opened elsewhere
		}
		cmds := []tea.Cmd{tickRefresh(m.opts.Refresh)}
		if !m.collectInFlight {
			m.collectInFlight = true
			cmds = append(cmds, m.collectCmd())
		}
		return m, tea.Batch(cmds...)
	case adminNameDoneMsg:
		return m.adminNameDone(msg)
	case supportDoneMsg:
		return m.supportDone(msg)
	case guardDoneMsg:
		return m.guardDone(msg)
	case selfTestDoneMsg:
		m.view.SelfTest = SelfTestView{Report: &msg.report, SaveErr: msg.saveErr}
		// Refresh the home screen too: its Self-test line reads the saved report.
		if !m.collectInFlight {
			m.collectInFlight = true
			return m, m.collectCmd()
		}
		return m, nil
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil
	}
	return m, nil
}

func (m model) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	if m.guard != nil && msg.String() != "ctrl+c" {
		m.guard.Touch(m.clock.Now())
	}
	// On the unlock prompts every printable key is part of the secret. The
	// shortcuts below (q, k, j, l, u, r, digits) used to fire first, so a console
	// password containing e.g. "l" or "r" could never be typed.
	if m.view.Page == PageAdminName {
		return m.handleAdminNameKey(msg)
	}
	if m.view.Page == PageSupport {
		return m.handleSupportKey(msg)
	}
	if m.view.Page == PageGuard {
		return m.handleGuardKey(msg)
	}
	if m.view.Page == PageUnlockPassword || m.view.Page == PageUnlockRecovery {
		switch {
		case msg.Type == tea.KeyRunes && len(msg.Runes) > 0:
			m.view.Secret += string(msg.Runes)
			return m, nil
		case msg.Type == tea.KeySpace:
			m.view.Secret += " "
			return m, nil
		}
	}
	switch msg.String() {
	case "ctrl+c", "q":
		return m, tea.Quit
	case "esc":
		m.digitBuf = ""
		m.view.Secret = ""
		m.view.UnlockMsg = ""
		if m.view.Page != PageHome {
			m.view.Page = PageHome
		}
		return m, nil
	case "l", "L":
		if m.guard != nil && m.view.Page == PageHome {
			m.guard.ManualLock()
			m.view.UnlockMsg = ""
		}
		return m, nil
	case "u", "U":
		if m.guard != nil && m.view.Page == PageHome {
			m.view.Page = PageUnlockPassword
			m.view.Secret = ""
			m.view.UnlockMsg = ""
		}
		return m, nil
	case "r", "R":
		if m.guard != nil && m.view.Page == PageHome {
			m.view.Page = PageUnlockRecovery
			m.view.Secret = ""
			m.view.UnlockMsg = ""
		}
		return m, nil
	case "enter":
		if m.view.Page == PageUnlockPassword || m.view.Page == PageUnlockRecovery {
			return m.submitUnlock()
		}
		m.digitBuf = ""
		if m.view.Page == PageSelfTest {
			return m.startSelfTest()
		}
		if m.view.Page == PageHome && m.view.Selected > 0 {
			item := menuByNumber(m.view.Selected)
			if item != nil {
				if item.Page == PageSelfTest {
					return m.startSelfTest()
				}
				if item.Page == PageAdminName {
					return m.openAdminName()
				}
				if item.Page == PageSupport {
					return m.openSupport()
				}
				if item.Page == PageGuard {
					return m.openGuard()
				}
				m.view.Page = item.Page
			}
		}
		return m, nil
	case "backspace":
		if m.view.Page == PageUnlockPassword || m.view.Page == PageUnlockRecovery {
			if len(m.view.Secret) > 0 {
				m.view.Secret = m.view.Secret[:len(m.view.Secret)-1]
			}
		}
		return m, nil
	case "pgup", "pgdown":
		if m.view.Page == PageSelfTest {
			m.scrollSelfTest(map[string]int{"pgup": -selfTestPageRows, "pgdown": selfTestPageRows}[msg.String()])
		}
		return m, nil
	case "up", "k":
		m.digitBuf = ""
		if m.view.Page == PageSelfTest {
			m.scrollSelfTest(-1)
			return m, nil
		}
		if m.view.Page == PageHome {
			m.view.Selected = wrapMenu(m.view.Selected - 1)
		}
		return m, nil
	case "down", "j":
		m.digitBuf = ""
		if m.view.Page == PageSelfTest {
			m.scrollSelfTest(1)
			return m, nil
		}
		if m.view.Page == PageHome {
			m.view.Selected = wrapMenu(m.view.Selected + 1)
		}
		return m, nil
	}
	if msg.Type == tea.KeyRunes && len(msg.Runes) > 0 {
		if m.view.Page == PageUnlockPassword || m.view.Page == PageUnlockRecovery {
			m.view.Secret += string(msg.Runes)
			return m, nil
		}
		for _, r := range msg.Runes {
			if r < '0' || r > '9' {
				continue
			}
			m.digitBuf += string(r)
		}
		if m.digitBuf == "" {
			return m, nil
		}
		n, err := strconv.Atoi(m.digitBuf)
		if err != nil {
			m.digitBuf = ""
			return m, nil
		}
		max := len(Menu())
		if n >= 1 && n <= max {
			m.view.Selected = n
		} else if d, e := strconv.Atoi(m.digitBuf[len(m.digitBuf)-1:]); e == nil && d >= 1 && d <= max {
			m.view.Selected = d
		}
		m.digitBuf = ""
	}
	return m, nil
}

func wrapMenu(n int) int {
	max := len(Menu())
	if n < 1 {
		return max
	}
	if n > max {
		return 1
	}
	return n
}

func menuByNumber(n int) *MenuItem {
	for i := range Menu() {
		if Menu()[i].Number == n {
			item := Menu()[i]
			return &item
		}
	}
	return nil
}

func (m model) View() string {
	vs := m.view
	if m.guard != nil {
		vs.Lock = m.guard.Snapshot(m.clock.Now())
	} else {
		vs.Lock = sessionlock.DisplaySnapshot{Locked: true}
	}
	return ui.CenterScreen(RenderScreen(m.theme, m.cat, m.ctx, vs), m.width, m.height)
}

func (m model) submitUnlock() (tea.Model, tea.Cmd) {
	if m.guard == nil {
		m.view.Page = PageHome
		return m, nil
	}
	now := m.clock.Now()
	var res sessionlock.TryResult
	switch m.view.Page {
	case PageUnlockPassword:
		res = m.guard.TryPassword(now, m.view.Secret)
	case PageUnlockRecovery:
		res = m.guard.TryRecovery(now, m.view.Secret)
	default:
		return m, nil
	}
	m.view.Secret = ""
	m.view.UnlockMsg = tryResultMessage(m.cat, res)
	if res == sessionlock.TryOK {
		m.view.Page = PageHome
		m.view.UnlockMsg = ""
		return m, nil
	}
	if res == sessionlock.TryLockout {
		snap := m.guard.Snapshot(now)
		m.view.UnlockMsg = formatLockoutFlash(m.cat, snap.LockoutRemaining)
		m.view.Page = PageHome
		return m, nil
	}
	return m, nil
}

type selfTestDoneMsg struct {
	report  selftest.Report
	saveErr string
}

// startSelfTest runs the same checks as `amastan selftest` (selftest.RunAppliance)
// in the background and opens the result page.
func (m model) startSelfTest() (tea.Model, tea.Cmd) {
	m.view.Page = PageSelfTest
	if m.view.SelfTest.Running {
		return m, nil
	}
	m.view.SelfTest = SelfTestView{Running: true}
	run := m.deps.RunSelfTest
	if run == nil {
		run = defaultRunSelfTest
	}
	root, stateDir := m.opts.Root, m.opts.StateDir
	return m, func() tea.Msg {
		rep, err := run(root, stateDir)
		msg := selfTestDoneMsg{report: rep}
		if err != nil {
			msg.saveErr = err.Error()
		}
		return msg
	}
}

func (m *model) scrollSelfTest(delta int) {
	st := &m.view.SelfTest
	if st.Report == nil {
		return
	}
	maxTop := len(selfTestLines(*st.Report)) - selfTestPageRows
	if maxTop < 0 {
		maxTop = 0
	}
	st.Scroll += delta
	if st.Scroll > maxTop {
		st.Scroll = maxTop
	}
	if st.Scroll < 0 {
		st.Scroll = 0
	}
}
