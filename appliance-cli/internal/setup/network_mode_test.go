package setup

import (
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
)

// B7.1: two network cards → Isolated by default; one card → Linked.
func TestDefaultNetworkModeIsolatedWithTwoNICs(t *testing.T) {
	two := Hardware{NICCount: 2, NICs: []string{"ens3", "ens4"}}
	d := FreshDraft(two, ui.LangEN)
	if d.Network.Mode != "isolated" || d.Network.MgmtNIC != "ens3" || d.Network.DataNIC != "ens4" {
		t.Fatalf("two NICs: mode=%q mgmt=%q data=%q", d.Network.Mode, d.Network.MgmtNIC, d.Network.DataNIC)
	}
	one := Hardware{NICCount: 1, NICs: []string{"ens3"}}
	if m := FreshDraft(one, ui.LangEN).Network.Mode; m != "linked" {
		t.Fatalf("one NIC: mode=%q", m)
	}
}

// B7.2: Linked on a two-card box says the other card is left alone.
func TestNetworkScreenSaysSecondNICUnconfiguredInLinked(t *testing.T) {
	cat := ui.DefaultCatalog()
	theme := ui.NewThemeForMode(ui.ColorNone)
	hw := Hardware{NICCount: 2, NICs: []string{"ens3", "ens4"}, RAMGiB: 32, CPUCores: 8}
	d := FreshDraft(hw, ui.LangEN)
	d.Network.Mode = "linked"
	got := Render(theme, cat, hw, d, ViewState{Step: StepNetwork})
	if !strings.Contains(got, "Linked: ens4 is left unconfigured (all on ens3).") {
		t.Fatalf("linked note missing:\n%s", got)
	}
	d.Network.Mode = "isolated"
	if got := Render(theme, cat, hw, d, ViewState{Step: StepNetwork}); strings.Contains(got, "left unconfigured") {
		t.Fatal("isolated must not show the linked note")
	}
	one := Hardware{NICCount: 1, NICs: []string{"ens3"}}
	if got := Render(theme, cat, one, FreshDraft(one, ui.LangEN), ViewState{Step: StepNetwork}); strings.Contains(got, "left unconfigured") {
		t.Fatal("single NIC must not show the linked note")
	}
}
