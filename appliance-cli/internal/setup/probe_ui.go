package setup

import (
	"strings"

	tea "github.com/charmbracelet/bubbletea"
)

type probeMsg struct {
	result ProbeResult
	key    string
}

func (m *model) networkProbeKey() string {
	n := m.draft.Network
	dns := ""
	if len(n.DNS) > 0 {
		dns = n.DNS[0]
	}
	return strings.Join([]string{
		strings.TrimSpace(n.Gateway),
		strings.TrimSpace(n.MgmtAddr),
		strings.TrimSpace(n.DataAddr),
		dns,
		strings.TrimSpace(n.ProxyURL),
		strings.ToLower(strings.TrimSpace(n.InternetVia)),
	}, "\x1e")
}

func (m *model) networkAddrsFilled() bool {
	n := m.draft.Network
	if strings.TrimSpace(n.MgmtAddr) == "" {
		return false
	}
	if strings.TrimSpace(n.DataAddr) == "" {
		return false
	}
	return strings.TrimSpace(n.Gateway) != ""
}

func (m *model) startNetworkProbe() tea.Cmd {
	if m.view.ProbeBusy {
		return nil
	}
	if !m.networkAddrsFilled() {
		m.draft.Probe = ProbeResult{Ran: true, Detail: "configure addresses first"}
		return nil
	}
	m.view.ProbeBusy = true
	key := m.networkProbeKey()
	d := m.draft
	probe := m.probe
	if probe == nil {
		probe = LiveProbe{}
	}
	return func() tea.Msg {
		return probeMsg{result: probe.Check(d), key: key}
	}
}

func (m *model) handleProbeMsg(msg probeMsg) (tea.Model, tea.Cmd) {
	m.view.ProbeBusy = false
	m.draft.Probe = msg.result
	m.view.LastProbeKey = msg.key
	if !m.draft.Probe.PingOK || !m.draft.Probe.DNSOK {
		m.view.ProbeAck = false
	}
	return m, nil
}

func (m *model) markNetworkDirty() {
	if m.view.Step != StepNetwork {
		return
	}
	if m.view.LastProbeKey != "" && m.view.LastProbeKey != m.networkProbeKey() {
		m.draft.Probe = ProbeResult{}
		m.view.LastProbeKey = ""
		m.view.ProbeAck = false
	}
}
