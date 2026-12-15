package setup

import (
	"strings"

	tea "github.com/charmbracelet/bubbletea"
)

func (m *model) handleFormStepKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	key := msg.String()
	switch key {
	case "tab":
		if m.view.Step == StepNameTime && m.view.Field == 2 {
			m.pickTimezoneIfFocused()
		}
		m.view.Field++
		m.clampFormField()
	case "shift+tab":
		if m.view.Field > 0 {
			m.view.Field--
		}
	case "backspace":
		if m.isChoiceField() {
			return m, nil
		}
		m.editTextField(false, "")
	case "up":
		if m.view.Step == StepStorage && m.view.Field == 0 {
			m.storageDiskUp()
		} else if m.view.Step == StepNameTime && m.view.Field == 2 && m.view.TzPickIndex >= 0 {
			m.tzPickUp()
		} else if m.view.Field > 0 {
			// Arrows move between fields like Tab (r1.0.1 only moved with Tab).
			m.view.Field--
		}
	case "down":
		if m.view.Step == StepStorage && m.view.Field == 0 {
			m.storageDiskDown()
		} else if m.view.Step == StepNameTime && m.view.Field == 2 && len(SearchTimezones(m.draft.Identity.Timezone, 1)) > 0 {
			m.tzPickDown()
		} else if m.view.Field < fieldCountForStep(m.view.Step, m.draft)-1 {
			m.view.Field++
		}
	case "k", "j":
		if ch, ok := formLetterKey(key); ok && m.isTextOrPasswordField() {
			m.editTextField(true, ch)
		}
	case " ":
		if m.isChoiceField() {
			m.nudgeChoice(1)
		} else if m.isTextOrPasswordField() {
			m.editTextField(true, " ")
		}
	case "left", "h", "right", "l":
		if m.isChoiceField() {
			delta := -1
			if key == "right" || key == "l" {
				delta = 1
			}
			m.nudgeChoice(delta)
		} else if ch, ok := formLetterKey(key); ok && m.isTextOrPasswordField() {
			m.editTextField(true, ch)
		}
	case "n", "N":
		if m.view.Step == StepStorage && m.view.Field == 0 && PackAllowsNoDataDisk(m.draft.Pack) {
			m.view.StorageDiskSel = -1
			m.draft.Storage.DataDisk = "none"
		} else if ch, ok := formLetterKey(key); ok && m.isTextOrPasswordField() {
			m.editTextField(true, ch)
		}
	default:
		if m.isChoiceField() {
			break
		}
		if m.view.Step == StepNameTime && m.view.Field == 2 && m.view.TzPickIndex >= 0 {
			return m, nil
		}
		if msg.Type == tea.KeyRunes {
			for _, r := range msg.Runes {
				if r == '\n' || r == '\r' {
					continue
				}
				m.editTextField(true, string(r))
			}
			return m, nil
		}
		if ch, ok := formLetterKey(key); ok && m.isTextOrPasswordField() {
			m.editTextField(true, ch)
		}
	}
	return m, nil
}

func formLetterKey(key string) (string, bool) {
	if key == "" {
		return "", false
	}
	runes := []rune(key)
	if len(runes) != 1 {
		return "", false
	}
	r := runes[0]
	if r >= 0x20 && r <= 0x7e {
		return string(r), true
	}
	return "", false
}

func (m *model) isTextOrPasswordField() bool {
	fields := stepFormFields(m.view.Step, m.draft)
	if m.view.Field < 0 || m.view.Field >= len(fields) {
		return false
	}
	k := fields[m.view.Field].kind
	return k == FieldText || k == FieldPassword
}

func (m *model) clampFormField() {
	max := fieldCountForStep(m.view.Step, m.draft) - 1
	if max < 0 {
		max = 0
	}
	if m.view.Field > max {
		m.view.Field = 0
	}
}

func (m *model) isChoiceField() bool {
	fields := stepFormFields(m.view.Step, m.draft)
	if m.view.Field < 0 || m.view.Field >= len(fields) {
		return false
	}
	k := fields[m.view.Field].kind
	return k == FieldChoice
}

func (m *model) nudgeChoice(delta int) {
	switch m.view.Step {
	case StepNetwork:
		m.markNetworkDirty()
		n := &m.draft.Network
		switch m.view.Field {
		case 0:
			cycleStr(&n.Mode, []string{"linked", "isolated"}, delta)
		case 1:
			cycleNIC(&n.MgmtNIC, m.draft.Hardware.NICs, delta)
		case 3:
			cycleNIC(&n.DataNIC, m.draft.Hardware.NICs, delta)
		case 7:
			cycleStr(&n.InternetVia, []string{"direct", "proxy"}, delta)
			m.clampFormField()
		}
	case StepCertificates:
		c := &m.draft.Certs
		switch m.view.Field {
		case 0:
			cycleStr(&c.Inspection, []string{"generate", "import", "off"}, delta)
		case 1:
			cycleStr(&c.AdminUI, []string{"ca-issued", "import"}, delta)
		}
	case StepStorage:
		if m.view.Field == 1 {
			cycleRetentionCap(&m.draft.Storage.RetentionCapPercent, delta)
		}
	}
}

func cycleRetentionCap(cur *int, delta int) {
	opts := []int{0, 10, 20, 50, 80}
	idx := 0
	for i, o := range opts {
		if o == *cur {
			idx = i
			break
		}
	}
	idx += delta
	for idx < 0 {
		idx += len(opts)
	}
	idx %= len(opts)
	*cur = opts[idx]
}

func cycleStr(cur *string, opts []string, delta int) {
	idx := 0
	for i, o := range opts {
		if o == *cur {
			idx = i
			break
		}
	}
	idx += delta
	for idx < 0 {
		idx += len(opts)
	}
	idx %= len(opts)
	*cur = opts[idx]
}

func cycleNIC(cur *string, nics []string, delta int) {
	if len(nics) == 0 {
		return
	}
	idx := 0
	for i, n := range nics {
		if n == *cur {
			idx = i
			break
		}
	}
	idx += delta
	for idx < 0 {
		idx += len(nics)
	}
	idx %= len(nics)
	*cur = nics[idx]
}

// fieldCharset is what a typed character may be in a field; "" means any
// (r1.0.1: address fields took letters and symbols).
func fieldCharset(step, field int) string {
	const digits = "0123456789"
	const letters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	switch step {
	case StepNetwork:
		switch field {
		case 2, 4: // management and data address, IP/prefix
			return digits + "./"
		case 5, 6: // gateway, DNS server
			return digits + "."
		}
	case StepNameTime:
		switch field {
		case 0: // hostname
			return letters + digits + "-"
		case 1, 3: // admin name, NTP server (name or address)
			return letters + digits + "-."
		case 2: // time zone, e.g. America/New_York, Etc/GMT+1
			return letters + digits + "/_-+"
		}
	}
	return ""
}

// filterTyped keeps only the characters the field accepts.
func filterTyped(add, charset string) string {
	if charset == "" {
		return add
	}
	var b strings.Builder
	for _, r := range add {
		if strings.ContainsRune(charset, r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

func (m *model) editTextField(append bool, add string) {
	if append {
		add = filterTyped(add, fieldCharset(m.view.Step, m.view.Field))
		if add == "" {
			return
		}
	}
	if m.view.Step == StepNetwork {
		m.markNetworkDirty()
	}
	switch m.view.Step {
	case StepNetwork:
		n := &m.draft.Network
		switch m.view.Field {
		case 2:
			editStr(&n.MgmtAddr, add, append)
		case 4:
			editStr(&n.DataAddr, add, append)
		case 5:
			editStr(&n.Gateway, add, append)
		case 6:
			if len(n.DNS) == 0 {
				n.DNS = []string{""}
			}
			editStr(&n.DNS[0], add, append)
		case 8:
			editStr(&n.ProxyURL, add, append)
		}
	case StepNameTime:
		id := &m.draft.Identity
		switch m.view.Field {
		case 0:
			if append && m.view.HostnameSuggested {
				id.Hostname = ""
			}
			m.view.HostnameSuggested = false
			editStr(&id.Hostname, add, append)
		case 1:
			editStr(&id.AdminFQDN, add, append)
		case 2:
			editStr(&id.Timezone, add, append)
			m.view.TzPickIndex = -1
		case 3:
			if len(id.NTP) == 0 {
				id.NTP = []string{""}
			}
			editStr(&id.NTP[0], add, append)
		}
	case StepAccounts:
		a := &m.draft.Accounts
		switch m.view.Field {
		case 0:
			editStr(&a.AdminUser, add, append)
		case 1:
			editStr(&a.AlertEmail, add, append)
		case 2:
			editStr(&a.AdminPassword, add, append)
		case 3:
			editStr(&m.view.AdminPw2, add, append)
		case 4:
			editStr(&a.ConsolePassword, add, append)
		case 5:
			editStr(&m.view.ConsolePw2, add, append)
		}
	}
}

func editStr(s *string, add string, append bool) {
	if append {
		*s += add
	} else if *s != "" {
		*s = truncateLastRune(*s)
	}
}

func (m *model) storageDiskUp() {
	if m.view.StorageDiskSel > -1 {
		m.view.StorageDiskSel--
	} else {
		return
	}
	m.applyDiskSel()
}

func (m *model) storageDiskDown() {
	max := len(m.view.Disks) - 1
	if PackAllowsNoDataDisk(m.draft.Pack) {
		if m.view.StorageDiskSel < max {
			m.view.StorageDiskSel++
		}
	} else if m.view.StorageDiskSel < max {
		m.view.StorageDiskSel++
	}
	m.applyDiskSel()
}

func (m *model) applyDiskSel() {
	if m.view.StorageDiskSel == -1 {
		m.draft.Storage.DataDisk = "none"
		return
	}
	if m.view.StorageDiskSel >= 0 && m.view.StorageDiskSel < len(m.view.Disks) {
		m.draft.Storage.DataDisk = m.view.Disks[m.view.StorageDiskSel].Path
	}
}

func (m *model) tzPickUp() {
	if m.view.TzPickIndex > 0 {
		m.view.TzPickIndex--
	} else if m.view.TzPickIndex == 0 {
		m.view.TzPickIndex = -1
	}
}

func (m *model) tzPickDown() {
	matches := SearchTimezones(m.draft.Identity.Timezone, 5)
	if len(matches) == 0 {
		return
	}
	if m.view.TzPickIndex < 0 {
		m.view.TzPickIndex = 0
		return
	}
	if m.view.TzPickIndex < len(matches)-1 {
		m.view.TzPickIndex++
	}
}

func (m *model) pickTimezoneIfFocused() bool {
	if m.view.Step != StepNameTime || m.view.Field != 2 {
		return false
	}
	matches := SearchTimezones(m.draft.Identity.Timezone, 5)
	if m.view.TzPickIndex >= 0 && m.view.TzPickIndex < len(matches) {
		m.draft.Identity.Timezone = matches[m.view.TzPickIndex]
		m.view.TzPickIndex = -1
		return true
	}
	return false
}

func (m *model) onEnterAccounts() bool {
	if m.draft.Accounts.AdminPassword != m.view.AdminPw2 {
		return false
	}
	if m.draft.Accounts.ConsolePassword != m.view.ConsolePw2 {
		return false
	}
	return true
}

func (m *model) prepareStepEnter(step int) {
	switch step {
	case StepNetwork:
		m.view.Field = 0
		m.view.ProbeAck = false
		m.view.ProbeBusy = false
		m.view.LastProbeKey = ""
		m.draft.Probe = ProbeResult{}
		m.draft.Network.MgmtDHCP = false
		m.draft.Network.DataDHCP = false
	case StepNameTime:
		m.view.Field = 0
		m.view.TzPickIndex = -1
		if strings.TrimSpace(m.draft.Identity.Hostname) == "" {
			// A real, editable value: the dim placeholder looked like one on the
			// Linux console, yet the step said "hostname must be a single DNS label".
			m.draft.Identity.Hostname = HostnamePlaceholderHint(m.draft.Hardware)
			m.view.HostnameSuggested = true
		}
	case StepAccounts:
		m.view.Field = 0
		m.view.AdminPw2 = ""
		m.view.ConsolePw2 = ""
	case StepCertificates:
		m.view.Field = 0
	case StepStorage:
		disks, err := ListBlockDevs("")
		if err != nil {
			disks = nil
		}
		m.view.Disks = disks
		m.view.Field = 0
		// Keep a disk chosen earlier (restored answers) when it is still there.
		if cur := m.draft.Storage.DataDisk; cur != "" {
			if cur == "none" && PackAllowsNoDataDisk(m.draft.Pack) {
				m.view.StorageDiskSel = -1
				return
			}
			for i, dk := range disks {
				if dk.Path == cur {
					m.view.StorageDiskSel = i
					return
				}
			}
		}
		if PackAllowsNoDataDisk(m.draft.Pack) {
			m.view.StorageDiskSel = -1
			m.draft.Storage.DataDisk = "none"
		} else if len(disks) > 0 {
			m.view.StorageDiskSel = 0
			m.draft.Storage.DataDisk = disks[0].Path
		} else {
			m.view.StorageDiskSel = -2
			m.draft.Storage.DataDisk = ""
		}
	}
}

func validateAccountsWithConfirm(a AccountsDraft, admin2, console2 string) []StepIssue {
	var issues []StepIssue
	if admin2 != "" && a.AdminPassword != "" && a.AdminPassword != admin2 {
		issues = append(issues, StepIssue{Field: "admin_pw2", Level: "error", Message: "Admin UI passwords do not match"})
	}
	if console2 != "" && a.ConsolePassword != "" && a.ConsolePassword != console2 {
		issues = append(issues, StepIssue{Field: "console_pw2", Level: "error", Message: "console passwords do not match"})
	}
	return issues
}

// Deprecated helpers kept for tests wiring tea.KeyMsg only through handleFormStepKey.
func (m *model) handleFormKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	return m.handleFormStepKey(msg)
}
