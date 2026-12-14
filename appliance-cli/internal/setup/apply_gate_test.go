package setup

import (
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
)

func TestEmptyDraftRefusedAtApply(t *testing.T) {
	hw := Hardware{CPUCores: 4, RAMGiB: 16, DiskGiB: 100, NICCount: 1, NICs: []string{"eth0"}}
	d := FreshDraft(hw, ui.LangEN)
	if DraftReadyForApply(d) {
		t.Fatal("empty draft must not apply")
	}
	issues := CollectApplyIssues(d)
	if len(issues) == 0 {
		t.Fatal("expected issues")
	}
}

func TestFreshDraftHasNoFixtureSecrets(t *testing.T) {
	hw := GoldenHardware()
	d := FreshDraft(hw, ui.LangEN)
	if d.Accounts.AdminPassword != "" || d.Accounts.ConsolePassword != "" {
		t.Fatal("fresh draft must not embed passwords")
	}
	if d.Identity.Hostname != "" {
		t.Fatal("hostname must not be pre-filled")
	}
	if d.Network.MgmtAddr != "" {
		t.Fatal("network must not be pre-filled with fixture CIDRs")
	}
}
