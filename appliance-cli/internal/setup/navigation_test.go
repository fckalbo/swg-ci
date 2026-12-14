package setup

import (
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
	tea "github.com/charmbracelet/bubbletea"
)

func networkModel(t *testing.T) *model {
	t.Helper()
	cat, _ := ui.LoadCatalog(ui.LangEN)
	m := newModel(Options{Lang: ui.LangEN, ColorMode: ui.ColorNone}, cat, Hardware{NICCount: 2, NICs: []string{"enp1s0", "enp6s0"}})
	m.view.Step = StepNetwork
	m.view.Field = 0
	n := &m.draft.Network
	n.Mode, n.MgmtNIC, n.DataNIC, n.InternetVia = "linked", "enp1s0", "enp6s0", "direct"
	return m
}

// r1.0.1: only Tab moved between fields; the founder expected the arrow keys.
func TestArrowKeysMoveBetweenNetworkFields(t *testing.T) {
	m := networkModel(t)
	m.handleKey(tea.KeyMsg{Type: tea.KeyDown})
	m.handleKey(tea.KeyMsg{Type: tea.KeyDown})
	if m.view.Field != 2 {
		t.Fatalf("after Down twice the field is %d, want 2", m.view.Field)
	}
	m.handleKey(tea.KeyMsg{Type: tea.KeyUp})
	if m.view.Field != 1 {
		t.Fatalf("after Up the field is %d, want 1", m.view.Field)
	}
	for i := 0; i < 20; i++ {
		m.handleKey(tea.KeyMsg{Type: tea.KeyDown})
	}
	if last := fieldCountForStep(StepNetwork, m.draft) - 1; m.view.Field != last {
		t.Fatalf("Down stops on the last field %d, got %d", last, m.view.Field)
	}
	m.view.Field = 0
	m.handleKey(tea.KeyMsg{Type: tea.KeyRight}) // Left/Right still change a choice
	if m.draft.Network.Mode != "isolated" {
		t.Fatalf("Right on Mode gave %q", m.draft.Network.Mode)
	}
}

// r1.0.1: the footer only listed keys, and a step that could not continue said nothing.
func TestBackAndNextButtonsShowWhetherTheStepCanContinue(t *testing.T) {
	m := networkModel(t)
	n := &m.draft.Network
	n.MgmtAddr, n.DataAddr, n.Gateway = "10.8.10.8", "10.8.20.11", "10.8.20.254"
	view := m.View()
	for _, want := range []string{"‹ Back  Esc", "Next ›  complete this step", "Mgmt address needs /prefix, e.g. 10.8.10.8/24"} {
		if !strings.Contains(view, want) {
			t.Fatalf("missing %q:\n%s", want, view)
		}
	}
	m.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	if m.view.Step != StepNetwork {
		t.Fatal("Enter must not leave a step with errors")
	}
	n.MgmtAddr, n.DataAddr, n.Gateway, n.DNS = "192.168.122.80/24", "192.168.122.81/24", "192.168.122.1", []string{"192.168.122.1"}
	if view := m.View(); !strings.Contains(view, "Next ›  Enter") {
		t.Fatalf("valid step should offer Next:\n%s", view)
	}
}

func TestWelcomeHasNoBackButton(t *testing.T) {
	cat, _ := ui.LoadCatalog(ui.LangEN)
	m := newModel(Options{Lang: ui.LangEN, ColorMode: ui.ColorNone}, cat, GoldenHardware())
	if view := m.View(); strings.Contains(view, "‹ Back") || !strings.Contains(view, "Next ›  Enter") {
		t.Fatalf("Welcome footer:\n%s", view)
	}
}

func TestGatewayOutsideMgmtSubnetNamesTheSubnet(t *testing.T) {
	m := networkModel(t)
	n := &m.draft.Network
	n.MgmtAddr, n.DataAddr, n.Gateway = "10.8.10.8/24", "10.8.20.11/24", "10.8.20.254"
	var msgs []string
	for _, iss := range ValidateStep(StepNetwork, m.draft) {
		msgs = append(msgs, iss.Message)
	}
	if !strings.Contains(strings.Join(msgs, "\n"), "gateway must be in the mgmt subnet 10.8.10.0/24") {
		t.Fatalf("gateway message: %q", msgs)
	}
}

// r1.0.1: an edition image greeted Community buyers with "Community Standard · Lite layout".
func TestWelcomeNamesTheEdition(t *testing.T) {
	for ed, want := range map[string]string{"community": "Amastan Community · up to 25 people", "lite": "Amastan Lite · up to 25 people"} {
		withEditionFile(t, ed)
		m := newModel(Options{Lang: ui.LangEN, ColorMode: ui.ColorNone}, ui.DefaultCatalog(), GoldenHardware())
		view := m.View()
		if !strings.Contains(view, want) || strings.Contains(view, "layout") {
			t.Fatalf("%s Welcome:\n%s", ed, view)
		}
	}
}

func typeInto(m *model, field int, text string) {
	m.view.Field = field
	for _, r := range text {
		m.handleKey(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
}

// r1.0.1: letters and symbols could be typed into address fields.
func TestAddressFieldsTakeOnlyAddressCharacters(t *testing.T) {
	m := networkModel(t)
	typeInto(m, 2, "1a0.b8!.10.8/2x4")
	if got := m.draft.Network.MgmtAddr; got != "10.8.10.8/24" {
		t.Fatalf("management address %q", got)
	}
	typeInto(m, 5, "10.8.1x0.1z")
	if got := m.draft.Network.Gateway; got != "10.8.10.1" {
		t.Fatalf("gateway %q", got)
	}
	typeInto(m, 5, "/a")
	if got := m.draft.Network.Gateway; got != "10.8.10.1" {
		t.Fatalf("a letter or '/' changed the gateway: %q", got)
	}
	typeInto(m, 6, "dns 1.1.1.1")
	if got := m.draft.Network.DNS[0]; got != "1.1.1.1" {
		t.Fatalf("DNS %q", got)
	}
	m.draft.Network.InternetVia = "proxy"
	typeInto(m, 8, "http://proxy:3128")
	if got := m.draft.Network.ProxyURL; got != "http://proxy:3128" {
		t.Fatalf("proxy URL must stay free text: %q", got)
	}
}

func TestNameAndTimeFieldsTakeOnlyNameCharacters(t *testing.T) {
	m := networkModel(t)
	m.view.Step = StepNameTime
	m.draft.Identity.Hostname = ""
	typeInto(m, 0, "gw_01.lab!")
	if got := m.draft.Identity.Hostname; got != "gw01lab" {
		t.Fatalf("hostname %q", got)
	}
	m.draft.Identity.NTP = nil
	typeInto(m, 3, "ntp.ubuntu.com:123")
	if got := m.draft.Identity.NTP[0]; got != "ntp.ubuntu.com123" {
		t.Fatalf("NTP %q", got)
	}
}

// The suggested hostname was a placeholder the step itself rejected as empty.
func TestNameAndTimeStartsWithAUsableHostname(t *testing.T) {
	m := networkModel(t)
	m.draft.Identity.Hostname = ""
	m.prepareStepEnter(StepNameTime)
	m.view.Step = StepNameTime
	if h := m.draft.Identity.Hostname; h != "swg-enp1s0" {
		t.Fatalf("hostname %q, want the suggestion swg-enp1s0", h)
	}
	for _, iss := range ValidateStep(StepNameTime, m.draft) {
		if iss.Field == "hostname" {
			t.Fatalf("suggested hostname rejected: %s", iss.Message)
		}
	}
}

func TestTypingReplacesTheSuggestedHostname(t *testing.T) {
	m := networkModel(t)
	m.draft.Identity.Hostname = ""
	m.prepareStepEnter(StepNameTime)
	m.view.Step = StepNameTime
	typeInto(m, 0, "gw1")
	if h := m.draft.Identity.Hostname; h != "gw1" {
		t.Fatalf("typing over the suggestion gave %q", h)
	}
	m.draft.Identity.Hostname = ""
	m.prepareStepEnter(StepNameTime)
	m.handleKey(tea.KeyMsg{Type: tea.KeyBackspace})
	if h := m.draft.Identity.Hostname; h != "swg-enp1s" {
		t.Fatalf("Backspace should edit the suggestion: %q", h)
	}
}

// r1.0.2: the Admin UI name was required and had to contain a dot, so a site
// without DNS (or one using the hostname "swg") could not continue.
func TestAdminUINameIsOptional(t *testing.T) {
	id := IdentityDraft{Hostname: "swg", Timezone: "UTC", NTP: []string{"pool.ntp.org"}}
	for _, name := range []string{"", "swg", "swg.corp.example", "Gw-1.example.com."} {
		id.AdminFQDN = name
		for _, iss := range validateIdentity(id) {
			if iss.Field == "fqdn" {
				t.Fatalf("Admin UI name %q rejected: %s", name, iss.Message)
			}
		}
	}
	for _, name := range []string{"-swg", "swg..example", "swg_1", "swg.-x", strings.Repeat("a", 64)} {
		id.AdminFQDN = name
		found := false
		for _, iss := range validateIdentity(id) {
			if iss.Field == "fqdn" {
				found = true
				if !strings.Contains(iss.Message, "left empty to use the management IP") {
					t.Fatalf("message for %q: %s", name, iss.Message)
				}
			}
		}
		if !found {
			t.Fatalf("Admin UI name %q accepted", name)
		}
	}
}

func TestEmptyAdminUINameShowsTheManagementIP(t *testing.T) {
	m := networkModel(t)
	m.draft.Network.MgmtAddr = "10.8.10.8/24"
	m.draft.Identity = IdentityDraft{Hostname: "swg", Timezone: "UTC", NTP: []string{"pool.ntp.org"}}
	m.view.Step = StepNameTime
	m.view.Field = 0
	if !CanAdvance(StepNameTime, m.draft) {
		t.Fatalf("Name and time blocked with an empty Admin UI name: %v", ValidateStep(StepNameTime, m.draft))
	}
	m.draft.Network.MgmtAddr = "192.168.100.100/24"
	if out := m.View(); !strings.Contains(out, "optional · empty = 192.168.100.100 ") {
		t.Fatalf("hint missing or cut:\n%s", out)
	}
	m.draft.Network.MgmtDHCP = true
	if out := m.View(); !strings.Contains(out, "optional · empty = management IP ") {
		t.Fatalf("DHCP hint missing or cut:\n%s", out)
	}
	fr, _ := ui.LoadCatalog(ui.LangFR)
	m.cat = fr
	m.draft.Network.MgmtDHCP = false
	if out := m.View(); !strings.Contains(out, "facultatif · vide = 192.168.100.100 ") {
		t.Fatalf("French hint missing or cut:\n%s", out)
	}
}
