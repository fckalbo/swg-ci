package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
)

func writeAVXFixture(t *testing.T, root, flags string) {
	t.Helper()
	writePreflightFixture(t, root, map[string]string{
		"proc/cpuinfo":                  "processor\t: 0\nflags\t\t: " + flags + "\n",
		"proc/modules":                  "ext4 1 0\n",
		"sys/class/dmi/id/sys_vendor":   "QEMU\n",
		"sys/class/dmi/id/product_name": "Standard PC\n",
	})
	if err := os.MkdirAll(filepath.Join(root, "sys/firmware/efi"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestApplyPlanNoAVXOmitsTriton(t *testing.T) {
	root := t.TempDir()
	writeAVXFixture(t, root, "fpu sse sse2 sse4_2")
	SetPreflightRootForTest(root)
	t.Cleanup(ResetPreflightRootForTest)

	d := GoldenDraft(GoldenHardware())
	d.Preflight = RunPreflight()
	d.Pack = PackCommunityStandard

	plan := PlanApplyStack(d, "")
	if !plan.AIBlocked {
		t.Fatal("no-AVX fixture must block AI")
	}
	for _, svc := range plan.Services {
		if svc == "triton" {
			t.Fatalf("apply plan must omit triton without AVX; services=%v modules=%q", plan.Services, plan.ModulesCSV)
		}
	}
	if strings.Contains(plan.ModulesCSV, "ai-edge") || strings.Contains(plan.ModulesCSV, "ai_guard") || strings.Contains(plan.ModulesCSV, "ai-heavy") {
		t.Fatalf("AI modules must be stripped: %q", plan.ModulesCSV)
	}
	msg := plan.AIReason
	if !strings.Contains(msg, "AI checks for unknown websites are off") {
		t.Fatalf("honest AI-off claim missing: %q", msg)
	}
	if !strings.Contains(msg, "AVX") {
		t.Fatalf("message must name AVX: %q", msg)
	}
	if !strings.Contains(strings.ToLower(msg), "swg_no_ai_unknown_action") && !strings.Contains(strings.ToLower(msg), "allow") {
		t.Fatalf("message must state unknown-site fallback exactly: %q", msg)
	}
}

func TestApplyPlanWithAVXIncludesTriton(t *testing.T) {
	root := t.TempDir()
	writeAVXFixture(t, root, "sse4_2 avx")
	SetPreflightRootForTest(root)
	t.Cleanup(ResetPreflightRootForTest)

	d := GoldenDraft(GoldenHardware())
	d.Preflight = RunPreflight()
	d.Pack = PackCommunityStandard

	plan := PlanApplyStack(d, "")
	if plan.AIBlocked {
		t.Fatal("AVX+SSE4.2 must allow AI")
	}
	found := false
	for _, svc := range plan.Services {
		if svc == "triton" {
			found = true
		}
	}
	if !found {
		t.Fatalf("apply plan with AVX must include triton; services=%v modules=%q", plan.Services, plan.ModulesCSV)
	}
}

func TestApplyPlanNoSSE42OmitsTriton(t *testing.T) {
	root := t.TempDir()
	writeAVXFixture(t, root, "fpu sse sse2 avx")
	SetPreflightRootForTest(root)
	t.Cleanup(ResetPreflightRootForTest)

	d := GoldenDraft(GoldenHardware())
	d.Preflight = RunPreflight()
	d.Pack = PackCommunityStandard
	plan := PlanApplyStack(d, "")
	if !plan.AIBlocked {
		t.Fatal("missing SSE4.2 must block AI")
	}
	for _, svc := range plan.Services {
		if svc == "triton" {
			t.Fatal("no Triton when SSE4.2 is missing")
		}
	}
}

func TestIsolatedRefusesBondMemberHole(t *testing.T) {
	cases := []struct {
		name string
		mut  func(*Draft)
	}{
		{"mgmt_bond_data_plain_member", func(d *Draft) {
			d.Hardware = Hardware{
				CPUCores: 8, RAMGiB: 32, DiskGiB: 200, DiskKnown: true,
				NICCount: 2, NICs: []string{"a", "b"}, PhysicalNICCount: 2,
			}
			d.Network.Mode = "isolated"
			d.Network.MgmtNIC = "bond0"
			d.Network.DataNIC = "b"
			d.Network.MgmtBondMode = "active-backup"
			d.Network.MgmtBondMembers = []string{"a", "b"}
			d.Network.MgmtAddr = "192.0.2.10/24"
			d.Network.DataAddr = "198.51.100.10/24"
		}},
		{"data_bond_mgmt_plain_member", func(d *Draft) {
			d.Hardware = Hardware{
				CPUCores: 8, RAMGiB: 32, DiskGiB: 200, DiskKnown: true,
				NICCount: 2, NICs: []string{"a", "b"}, PhysicalNICCount: 2,
			}
			d.Network.Mode = "isolated"
			d.Network.MgmtNIC = "b"
			d.Network.DataNIC = "bond1"
			d.Network.DataBondMode = "active-backup"
			d.Network.DataBondMembers = []string{"a", "b"}
			d.Network.MgmtAddr = "192.0.2.10/24"
			d.Network.DataAddr = "198.51.100.10/24"
		}},
		{"shared_plain_via_vlan_and_bond", func(d *Draft) {
			d.Hardware = Hardware{
				CPUCores: 8, RAMGiB: 32, DiskGiB: 200, DiskKnown: true,
				NICCount: 3, NICs: []string{"a", "b", "c"}, PhysicalNICCount: 3,
			}
			d.Network.Mode = "isolated"
			d.Network.MgmtNIC = "a"
			d.Network.MgmtVLAN = "10"
			d.Network.DataNIC = "bond1"
			d.Network.DataBondMode = "802.3ad"
			d.Network.DataBondMembers = []string{"a", "c"}
			d.Network.MgmtAddr = "192.0.2.10/24"
			d.Network.DataAddr = "198.51.100.10/24"
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := GoldenDraft(GoldenHardware())
			tc.mut(&d)
			if CanAdvance(StepNetwork, d) {
				t.Fatalf("%s: Isolated must refuse overlapping physical members", tc.name)
			}
		})
	}
}

func TestWelcomeAndPackPaintPreflightPlain(t *testing.T) {
	root := t.TempDir()
	writeAVXFixture(t, root, "fpu sse sse2 sse4_2")
	SetPreflightRootForTest(root)
	t.Cleanup(ResetPreflightRootForTest)

	hw := GoldenHardware()
	d := GoldenDraft(hw)
	d.Preflight = RunPreflight()
	cat, err := ui.LoadCatalog(ui.LangEN)
	if err != nil {
		t.Fatal(err)
	}
	theme := ui.NewThemeForModeGlyphs(ui.ColorNone, false)

	welcome := Render(theme, cat, hw, d, ViewState{Step: StepWelcome})
	pack := Render(theme, cat, hw, d, ViewState{Step: StepPack, PackIndex: 0})

	for _, plain := range FormatPreflightPlain(d.Preflight) {
		snip := plain
		if len(snip) > 24 {
			snip = snip[:24]
		}
		if !strings.Contains(welcome, snip) {
			t.Fatalf("Welcome must paint FormatPreflightPlain text %q\n%s", plain, welcome)
		}
	}
	// Pack is denser: assert painted AVX/preflight text (not only ValidateStep).
	if !strings.Contains(pack, "BLOCK:") && !strings.Contains(pack, "AVX") && !strings.Contains(pack, "avx") {
		t.Fatalf("Pack must paint preflight/AVX text\n%s", pack)
	}
	msg := AIPartsBlockMessage(d)
	if msg == "" {
		t.Fatal("expected AI block message")
	}
	snip := msg
	if len(snip) > 32 {
		snip = snip[:32]
	}
	if !strings.Contains(welcome, snip) {
		t.Fatalf("Welcome must show AI-off message %q\n%s", msg, welcome)
	}
	if !strings.Contains(pack, "AI checks for unknown websites are off") && !strings.Contains(pack, snip) {
		t.Fatalf("Pack must show AI-off message\n%s", pack)
	}
	if OfferAIParts(d) {
		t.Fatal("Pack must not offer AI without AVX")
	}
}
