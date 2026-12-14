package setup

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/plan"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/selftest"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
	tea "github.com/charmbracelet/bubbletea"
)

type model struct {
	opts       Options
	theme      ui.Theme
	cat        *ui.Catalog
	hw         Hardware
	draft      Draft
	view       ViewState
	stderr     io.Writer
	probe      NetworkProbe
	diskRunner PrivDiskRunner
	quitting   bool
	done       bool
	draftPath  string // saved answers across reboots; "" = not kept
	// runSelfTest is the appliance self-test (selftest.RunAppliance, the code
	// behind `amastan selftest`); tests inject a fake.
	runSelfTest func() (selftest.Report, error)
	width       int
	height      int
}

func newModel(opts Options, cat *ui.Catalog, hw Hardware) *model {
	d := FreshDraft(hw, opts.Lang)
	idx := BestPackIndex(hw)
	packs := Packs()
	if idx >= 0 && idx < len(packs) {
		d.Pack = packs[idx].ID
		d.Layout = SuggestLayout(hw, packs[idx].ID)
	}
	if applyEditionPreset(&d, hw) {
		idx = packIndex(d.Pack)
	}
	m := &model{
		opts:      opts,
		theme:     ui.NewThemeForModeGlyphs(opts.ColorMode, opts.GlyphUTF8),
		cat:       cat,
		hw:        hw,
		draft:     d,
		view:      ViewState{Step: StepWelcome, PackIndex: idx, TzPickIndex: -1},
		probe:     LiveProbe{},
		draftPath: draftPath(),
	}
	m.restoreSaved()
	return m
}

// restoreSaved brings back the answers of a Setup that was interrupted (power
// cut, reboot). Passwords and the licence key are asked again; a finished disk
// enrolment is not repeated (no recovery code to retype).
func (m *model) restoreSaved() {
	if diskEnrolmentComplete() {
		m.draft.Storage.DiskEncAck = true
		m.view.DiskEncDone = true
	}
	if m.draftPath == "" {
		return
	}
	saved, ok := LoadDraft(m.draftPath)
	if !ok {
		return
	}
	d, step := restoreDraft(m.draft, saved)
	if m.draft.Edition != "" {
		// The image edition wins over a pack saved earlier.
		d.Edition, d.Pack, d.Layout = m.draft.Edition, m.draft.Pack, m.draft.Layout
		if step == StepPack {
			step = StepAgreement
		}
	}
	if d.EULAAccept && d.EULASha256 != EULASha256(m.cat) {
		d.EULAAccept, d.EULAAtEnd = false, false
		if step > StepAgreement {
			step = StepAgreement
		}
	}
	m.draft = d
	m.view.PackIndex = packIndex(d.Pack)
	m.view.EULAAccept = d.EULAAccept
	m.view.Step = step
	m.view.LangChoice = langChoiceFor(d)
	m.useDraftLanguage()
	m.prepareStepEnter(step)
}

// saveDraft keeps the answers after each step change (best effort: Setup works
// without it, it only spares retyping after a reboot).
func (m *model) saveDraft() {
	if m.draftPath == "" || m.view.Step > StepReview {
		return
	}
	_ = SaveDraft(m.draftPath, m.draft, m.view.Step)
}

func packIndex(id PackID) int {
	for i, p := range Packs() {
		if p.ID == id {
			return i
		}
	}
	return 0
}

func (m *model) Init() tea.Cmd {
	return tea.EnterAltScreen
}

func runInteractive(opts Options, cat *ui.Catalog, hw Hardware, stdout, stderr io.Writer) int {
	if stdout == nil {
		stdout = os.Stdout
	}
	if stderr == nil {
		stderr = os.Stderr
	}
	m := newModel(opts, cat, hw)
	m.stderr = stderr
	prog := tea.NewProgram(m, tea.WithOutput(stdout))
	final, err := prog.Run()
	if err != nil {
		return 3
	}
	fm, ok := final.(*model)
	if !ok {
		return 0
	}
	if fm.quitting && !fm.done {
		return 1
	}
	if fm.done {
		return 0
	}
	return 0
}

func (m *model) View() string {
	return ui.CenterScreen(Render(m.theme, m.cat, m.hw, m.draft, m.view), m.width, m.height)
}

// useDraftLanguage switches Setup's own text to the chosen language (r1.0.0 kept
// the start-up catalog, so choosing Français only changed the agreement file).
func (m *model) useDraftLanguage() {
	if m.cat != nil && m.cat.Lang() == m.draft.Lang {
		return
	}
	if c, err := ui.LoadCatalog(m.draft.Lang); err == nil {
		m.cat = c
	}
}

// langChoiceFor is the Language-step row for a saved language (0 English, 1 Français).
func langChoiceFor(d Draft) int {
	if d.Lang == ui.LangFR {
		return 1
	}
	return 0
}

func (m *model) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	prevStep := m.view.Step
	defer func() {
		if m.view.Step == StepLanguage && prevStep != StepLanguage {
			m.view.LangChoice = langChoiceFor(m.draft)
		}
	}()
	key := msg.String()
	switch key {
	case "ctrl+c":
		m.quitting = true
		return m, tea.Quit
	case "esc":
		if m.view.Step > StepWelcome {
			m.view.Step--
			if m.view.Step == StepPack && m.draft.Edition != "" {
				m.view.Step-- // Pack is not offered on an edition image
			}
			return m, nil
		}
		return m, nil
	}
	switch m.view.Step {
	case StepWelcome:
		if key == "enter" {
			m.view.Step = StepLanguage
		}
	case StepLanguage:
		switch key {
		case "up", "k":
			m.view.LangChoice = 0
		case "down", "j":
			m.view.LangChoice = 1
		case "left", "h":
			m.view.LangChoice = 0
		case "right", "l":
			m.view.LangChoice = 1
		case "tab", "shift+tab", " ", "space":
			// The footer offers Tab; Space is the usual radio-button key.
			m.view.LangChoice = 1 - m.view.LangChoice
		case "enter":
			if m.view.LangChoice == 1 {
				m.draft.Lang = ui.LangFR
			} else {
				m.draft.Lang = ui.LangEN
			}
			m.useDraftLanguage()
			m.view.Step = StepPack
			if m.draft.Edition != "" {
				m.view.Step = StepAgreement // the image edition already chose the pack
			}
		}
	case StepPack:
		switch key {
		case "up", "k":
			if m.view.PackIndex > 0 {
				m.view.PackIndex--
			}
		case "down", "j":
			if m.view.PackIndex < len(Packs())-1 {
				m.view.PackIndex++
			}
		case "enter":
			packs := Packs()
			if m.view.PackIndex >= 0 && m.view.PackIndex < len(packs) {
				p := packs[m.view.PackIndex]
				if AssessFit(m.hw, p) == FitFail {
					return m, nil
				}
				m.draft.Pack = p.ID
				m.draft.Layout = SuggestLayout(m.hw, p.ID)
				m.view.Step = StepAgreement
			}
		}
	case StepAgreement:
		switch key {
		case "up":
			if m.view.EULAScrollTop > 0 {
				m.view.EULAScrollTop--
			}
		case "down":
			m.view.EULAScrollTop++
			if EULAAtEnd(m.cat, m.view.EULAScrollTop) {
				m.draft.EULAAtEnd = true
			}
		case " ":
			if m.draft.EULAAtEnd || EULAAtEnd(m.cat, m.view.EULAScrollTop) {
				m.draft.EULAAtEnd = true
				m.view.EULAAccept = !m.view.EULAAccept
				m.draft.EULAAccept = m.view.EULAAccept
			}
		case "tab":
			m.view.DeclineSelected = !m.view.DeclineSelected
		case "enter":
			if m.view.DeclineSelected {
				m.quitting = true
				return m, tea.Quit
			}
			m.draft.EULAAccept = m.view.EULAAccept
			if EULAAtEnd(m.cat, m.view.EULAScrollTop) {
				m.draft.EULAAtEnd = true
			}
			m.draft.EULASha256 = EULASha256(m.cat)
			if !CanAdvance(StepAgreement, m.draft) {
				return m, nil
			}
			m.view.Step = StepLicence
			if IsCommunityPack(m.draft.Pack) {
				m.view.LicenceKey = ""
				m.draft.LicenceKey = ""
			}
		}
	case StepLicence:
		switch key {
		case "tab":
			m.view.LicenceFocused = !m.view.LicenceFocused
		case "backspace":
			if len(m.view.LicenceKey) > 0 {
				m.view.LicenceKey = truncateLastRune(m.view.LicenceKey)
				m.draft.LicenceKey = m.view.LicenceKey
			}
		case "enter":
			m.draft.LicenceKey = strings.TrimSpace(m.view.LicenceKey)
			if !CanAdvance(StepLicence, m.draft) {
				return m, nil
			}
			m.view.Step = StepNetwork
			m.prepareStepEnter(StepNetwork)
			return m, nil
		default:
			if msg.Type == tea.KeyRunes {
				for _, r := range msg.Runes {
					if r == '\n' || r == '\r' {
						continue
					}
					m.view.LicenceKey += string(r)
				}
				m.draft.LicenceKey = m.view.LicenceKey
			}
		}
	case StepStorage:
		if m.view.StorageSub == 2 || m.view.StorageSub == 3 || m.view.StorageSub == 4 {
			return m.handleStorageTextInput(msg)
		}
		switch key {
		case "e":
			if m.view.StorageSub == 0 && !m.view.StorageBusy {
				return m, m.startDiskEnrol()
			}
		case "r":
			if m.view.StorageSub == 0 {
				_, err := ReplaceRecoverySlot(nil)
				if err != nil {
					m.view.StorageError = err.Error()
				}
			}
		case "enter":
			switch m.view.StorageSub {
			case 1:
				m.view.StorageSub = 2
				m.view.RecoveryConfirm = ""
			default:
				if !CanAdvance(StepStorage, m.draft) {
					return m, nil
				}
				m.view.Step = StepDirectory
			}
		}
	case StepTraffic:
		switch key {
		case "c":
			m.draft.Traffic.FailMode = "closed"
		case "m":
			m.draft.Traffic.FailMode = "monitor_7d"
		case "o":
			m.draft.Traffic.FailMode = "open"
		case "enter":
			if !CanAdvance(StepTraffic, m.draft) {
				return m, nil
			}
			m.view.Step = StepReview
			m.view.ApplyConfirm = false
		}
	case StepReview:
		switch key {
		case "enter":
			if m.view.ApplyBusy {
				return m, nil
			}
			if !DraftReadyForApply(m.draft) {
				return m, nil
			}
			if !m.view.ApplyConfirm {
				m.view.ApplyConfirm = true
				return m, nil
			}
			m.view.ApplyBusy = true
			m.view.ApplyError = ""
			return m, m.runSetupApply()
		case "esc":
			m.view.ApplyConfirm = false
		}
	case StepDone:
		switch key {
		case "enter":
			m.done = true
			m.quitting = true
			return m, tea.Quit
		case "r", "R":
			return m, m.startSelfTest()
		}
	default:
		if (key == "ctrl+p" || key == "f5") && m.view.Step == StepNetwork {
			cmd := m.startNetworkProbe()
			return m, cmd
		}
		if key == "ctrl+a" && m.view.Step == StepNetwork && m.draft.Probe.Ran && (!m.draft.Probe.PingOK || !m.draft.Probe.DNSOK) {
			m.view.ProbeAck = true
			return m, nil
		}
		if m.view.Step >= StepNetwork && m.view.Step <= StepStorage {
			if m.formNavigationKey(key, msg) {
				if m.view.Step == StepStorage && m.view.StorageSub != 0 {
					// disk enc sub-screens keep existing handlers
				} else {
					return m.handleFormStepKey(msg)
				}
			}
		}
		if key == "s" && (m.view.Step == StepDirectory || m.view.Step == StepAlerts) {
			if m.view.Step == StepDirectory {
				m.draft.Directory.Skipped = true
				m.view.Step = StepAlerts
			} else {
				m.draft.Alerts.Skipped = true
				m.view.Step = StepTraffic
			}
			return m, nil
		}
		if key == "enter" {
			if m.view.Step == StepNameTime && m.view.Field == 2 {
				cur := strings.TrimSpace(m.draft.Identity.Timezone)
				matches := SearchTimezones(cur, 5)
				if len(matches) == 1 && m.view.TzPickIndex < 0 && cur != matches[0] {
					m.draft.Identity.Timezone = matches[0]
					return m, nil
				}
				if m.pickTimezoneIfFocused() {
					return m, nil
				}
			}
			if m.view.Step == StepNetwork {
				if m.view.ProbeBusy {
					return m, nil
				}
				issues := ValidateStep(StepNetwork, m.draft)
				for _, iss := range issues {
					if iss.Level == "warn" && iss.Field == "probe" && !m.view.ProbeAck {
						return m, nil
					}
				}
			}
			if m.view.Step == StepAccounts && !m.onEnterAccounts() {
				return m, nil
			}
			if m.view.Step == StepReview && !DraftReadyForApply(m.draft) {
				return m, nil
			}
			if m.view.Step >= StepNetwork && m.view.Step <= StepStorage {
				if !CanAdvanceStep(m.view.Step, m.draft, m.view) {
					return m, nil
				}
			} else if !CanAdvance(m.view.Step, m.draft) {
				return m, nil
			}
			next := m.view.Step + 1
			m.prepareStepEnter(next)
			if m.view.Step == LastImplementedStep {
				m.done = true
				m.quitting = true
				return m, tea.Quit
			}
			m.view.Step = next
		}
	}
	return m, nil
}

func (m *model) formNavigationKey(key string, msg tea.KeyMsg) bool {
	if key == "up" || key == "down" || key == " " ||
		key == "left" || key == "right" || key == "tab" || key == "shift+tab" || key == "backspace" {
		return true
	}
	if msg.Type == tea.KeyRunes {
		return true
	}
	if m.isTextOrPasswordField() {
		if _, ok := formLetterKey(key); ok {
			return true
		}
	}
	if m.view.Step == StepStorage && m.view.Field == 0 && (key == "n" || key == "N") {
		return true
	}
	return false
}

func (m *model) handleStorageTextInput(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	switch key {
	case "backspace":
		switch m.view.StorageSub {
		case 2:
			m.view.RecoveryConfirm = truncateLastRune(m.view.RecoveryConfirm)
		case 4:
			m.view.RecoveryRetype = truncateLastRune(m.view.RecoveryRetype)
		case 3:
			if m.view.ManualPassFocus == 0 {
				m.view.ManualPass = truncateLastRune(m.view.ManualPass)
			} else {
				m.view.ManualPass2 = truncateLastRune(m.view.ManualPass2)
			}
		}
		return m, nil
	case "tab":
		if m.view.StorageSub == 3 {
			m.view.ManualPassFocus = 1 - m.view.ManualPassFocus
		}
		return m, nil
	case "enter":
		if m.view.StorageSub == 4 {
			if err := diskencrypt.ValidateRecoveryShape(m.view.RecoveryRetype); err != nil {
				m.view.StorageError = err.Error()
				return m, nil
			}
			m.view.RecoveryCode = m.view.RecoveryRetype
			m.view.StorageSub = 2
			m.view.RecoveryConfirm = ""
			m.view.StorageError = ""
			return m, nil
		}
		if m.view.StorageSub == 2 {
			if err := m.validateRecoveryConfirmGroup(); err != nil {
				m.view.StorageError = err.Error()
				return m, nil
			}
			m.view.StorageError = ""
			if HostTPMPresent() {
				m.finishDiskEnrolment()
			} else {
				m.view.StorageSub = 3
				m.view.ManualPassFocus = 0
				m.view.ManualPass = ""
				m.view.ManualPass2 = ""
			}
		} else if m.view.StorageSub == 3 {
			if m.view.ManualPassFocus == 0 {
				m.view.ManualPassFocus = 1
			} else {
				m.finishDiskEnrolment()
			}
		}
		return m, nil
	default:
		runes := msg.Runes
		if len(runes) == 0 && len(key) == 1 {
			runes = []rune(key)
		}
		for _, r := range runes {
			if r == '\n' || r == '\r' {
				continue
			}
			if m.view.StorageSub == 2 {
				if len(m.view.RecoveryConfirm) < 8 {
					m.view.RecoveryConfirm += string(r)
				}
			} else if m.view.StorageSub == 4 {
				if len(m.view.RecoveryRetype) < 80 {
					m.view.RecoveryRetype += string(r)
				}
			} else if m.view.ManualPassFocus == 0 {
				if len(m.view.ManualPass) < 64 {
					m.view.ManualPass += string(r)
				}
			} else if len(m.view.ManualPass2) < 64 {
				m.view.ManualPass2 += string(r)
			}
		}
		return m, nil
	}
}

func (m *model) validateRecoveryConfirmGroup() error {
	if m.view.RecoveryCode == "" {
		return fmt.Errorf("recovery code not available; retype the full code first")
	}
	want, err := diskencrypt.LastGroup(m.view.RecoveryCode)
	if err != nil {
		return err
	}
	if m.view.RecoveryConfirm != want {
		return fmt.Errorf("recovery confirmation does not match")
	}
	return nil
}

func (m *model) runSetupApply() tea.Cmd {
	return func() tea.Msg {
		if diskencrypt.HostIsLabAppliance() {
			return applyMsg{err: fmt.Errorf("refusing live apply on lab appliance")}
		}
		var runner plan.Runner
		fake := false
		execRunner, err := plan.NewExecRunner()
		if err != nil {
			if diskencrypt.TestOverridesActive() {
				runner = &plan.FakeRunner{}
				fake = true
			} else {
				return applyMsg{err: err}
			}
		} else {
			execRunner.Quiet = true // the TUI owns the screen
			runner = execRunner
		}
		res, err := FullApply(m.draft, LoadCurrent(), ApplyConfig{
			Runner:        runner,
			FakeRecord:    fake,
			AdminPassword: m.draft.Accounts.AdminPassword,
		})
		if err != nil {
			return applyMsg{err: err}
		}
		m.draft.Accounts.AdminPassword = ""
		m.draft.Accounts.ConsolePassword = ""
		return applyMsg{result: res}
	}
}

type applyMsg struct {
	result ApplyResult
	err    error
}

func (m *model) handleApplyMsg(msg applyMsg) (tea.Model, tea.Cmd) {
	m.view.ApplyBusy = false
	if msg.err != nil {
		m.view.ApplyError = msg.err.Error()
		m.view.ApplyConfirm = false
		return m, nil
	}
	if !msg.result.StackActive && !strings.Contains(msg.result.StackDetail, "fixture") {
		m.view.ApplyError = msg.result.StackDetail
		return m, nil
	}
	m.view.ApplyDone = true
	m.view.ApplyError = ""
	if m.draftPath != "" {
		_ = RemoveDraft(m.draftPath)
	}
	m.view.StackSummary = msg.result.StackDetail
	m.view.Step = StepDone
	return m, m.startSelfTest()
}

type selfTestMsg struct {
	report selftest.Report
	err    error
}

// startSelfTest runs the real self-test once the stack is up; its result is
// what the Self-test step shows (and what the console reads from last.json).
func (m *model) startSelfTest() tea.Cmd {
	if m.view.SelfTestRunning {
		return nil
	}
	m.view.SelfTestRunning = true
	m.view.SelfTestErr = ""
	run := m.runSelfTest
	if run == nil {
		run = func() (selftest.Report, error) { return selftest.RunAppliance(selftest.RunOptions{}) }
	}
	return func() tea.Msg {
		rep, err := run()
		return selfTestMsg{report: rep, err: err}
	}
}

func (m *model) handleSelfTestMsg(msg selfTestMsg) (tea.Model, tea.Cmd) {
	m.view.SelfTestRunning = false
	rep := msg.report
	m.view.SelfTestReport = &rep
	if msg.err != nil {
		m.view.SelfTestErr = msg.err.Error()
	}
	return m, nil
}

func (m *model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case applyMsg:
		return m.handleApplyMsg(msg)
	case selfTestMsg:
		return m.handleSelfTestMsg(msg)
	case probeMsg:
		return m.handleProbeMsg(msg)
	case diskEnrolMsg:
		return m.handleDiskEnrolMsg(msg)
	case tea.KeyMsg:
		before := m.view.Step
		res, cmd := m.handleKey(msg)
		if m.view.Step != before {
			m.saveDraft()
		}
		return res, cmd
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil
	}
	return m, nil
}

func (m *model) finishDiskEnrolment() {
	m.view.StorageError = ""
	if !HostTPMPresent() {
		if m.view.ManualPass != m.view.ManualPass2 {
			m.view.StorageError = "disk passphrases do not match"
			return
		}
		if err := validateOperatorSecret(m.view.ManualPass, "disk passphrase", 12); err != nil {
			m.view.StorageError = err.Error()
			return
		}
	}
	if err := ConfirmRecoveryAck(m.view.RecoveryConfirm, m.view.RecoveryCode, m.view.ManualPass, nil); err != nil {
		m.view.StorageError = err.Error()
		return
	}
	m.draft.Storage.DiskEncAck = true
	m.view.DiskEncDone = true
	m.view.StorageSub = 0
	m.view.RecoveryCode = ""
	m.view.RecoveryConfirm = ""
	m.view.ManualPass = ""
	m.view.ManualPass2 = ""
}
