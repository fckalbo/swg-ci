package setup

import (
	"errors"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	tea "github.com/charmbracelet/bubbletea"
)

type diskEnrolMsg struct {
	err          error
	recoveryCode string
	sub          int // 0 ok main, 1 show code, 4 retype flow
}

func (m *model) diskRunnerOrDefault() PrivDiskRunner {
	if m.diskRunner != nil {
		return m.diskRunner
	}
	return execPrivDisk{}
}

func (m *model) startDiskEnrol() tea.Cmd {
	if m.view.StorageBusy {
		return nil
	}
	if diskEnrolmentComplete() {
		// Already enrolled (e.g. Setup restarted after a reboot): nothing to redo,
		// and the recovery code is not asked again.
		m.draft.Storage.DiskEncAck = true
		m.view.DiskEncDone = true
		m.view.StorageError = ""
		return nil
	}
	m.view.StorageBusy = true
	m.view.StorageError = ""
	runner := m.diskRunnerOrDefault()
	return func() tea.Msg {
		if _, err := RunDiskEnrolUntilRecovery(runner); err != nil {
			return diskEnrolMsg{err: err}
		}
		code, err := BeginRecoveryStep(runner)
		if err != nil {
			if errors.Is(err, diskencrypt.ErrRecoveryAlreadyEnrolled) {
				return diskEnrolMsg{sub: 4, err: err}
			}
			return diskEnrolMsg{err: err}
		}
		return diskEnrolMsg{recoveryCode: code, sub: 1}
	}
}

func (m *model) handleDiskEnrolMsg(msg diskEnrolMsg) (tea.Model, tea.Cmd) {
	m.view.StorageBusy = false
	if msg.err != nil {
		if msg.sub == 4 {
			m.view.StorageSub = 4
			m.view.RecoveryRetype = ""
			m.view.StorageError = "Recovery already enrolled. Retype the full code. Rotation is not available in G1 (see docs/ops/disk-encryption.md)."
			return m, nil
		}
		m.view.StorageError = msg.err.Error()
		return m, nil
	}
	if msg.sub == 1 {
		m.view.RecoveryCode = msg.recoveryCode
		m.view.StorageSub = 1
	}
	return m, nil
}
