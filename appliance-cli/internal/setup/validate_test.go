package setup

import (
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
)

func TestValidateLicenceTokenShape(t *testing.T) {
	valid := "SWG-LIC-v2.eyJhIjoxfQ.eyJwIjoxfQ.c2ln"
	if err := ValidateLicenceTokenShape(valid); err != nil {
		t.Fatalf("valid token: %v", err)
	}
	for _, bad := range []string{"", "SWG-LIC-v1.x", "SWG-LIC-v2.onlythreeparts", "SWG-LIC-v2..b.c"} {
		if err := ValidateLicenceTokenShape(bad); err == nil {
			t.Fatalf("expected error for %q", bad)
		}
	}
}

func TestAssessFitGoldenHardware(t *testing.T) {
	hw := GoldenHardware()
	packs := Packs()
	expect := map[PackID]Fit{
		PackCommunityLite:     FitOK,
		PackCommunityStandard: FitOK,
		PackBusiness50:        FitOK,
		PackBusiness100:       FitOK,
		PackCompany300:        FitWarn,
		PackCompany500:        FitFail,
		PackCompany1000:       FitDot,
	}
	for _, p := range packs {
		got := AssessFit(hw, p)
		if got != expect[p.ID] {
			t.Fatalf("%s: got %v want %v", p.ID, got, expect[p.ID])
		}
	}
}

func TestAgreementGating(t *testing.T) {
	cat, _ := ui.LoadCatalog(ui.LangEN)
	d := Draft{EULAAccept: true, EULAAtEnd: false}
	if CanAdvance(StepAgreement, d) {
		t.Fatal("must scroll to end")
	}
	d.EULAAtEnd = true
	if !CanAdvance(StepAgreement, d) {
		t.Fatal("accept+scroll should pass")
	}
	_ = cat
}

func TestLicenceCommunitySkipsKey(t *testing.T) {
	d := Draft{Pack: PackCommunityStandard, LicenceKey: ""}
	if !CanAdvance(StepLicence, d) {
		t.Fatal("community pack should not require key")
	}
	d.Pack = PackBusiness100
	if CanAdvance(StepLicence, d) {
		t.Fatal("paid pack without key must block advance")
	}
	issues := ValidateStep(StepLicence, d)
	if len(issues) != 1 || issues[0].Level != "error" {
		t.Fatalf("issues: %+v", issues)
	}
}

func TestIsolatedNeedsTwoNICs(t *testing.T) {
	d := GoldenDraft(GoldenHardware())
	d.Network.Mode = "isolated"
	d.Network.MgmtNIC = "ens3"
	d.Network.DataNIC = "ens3"
	if CanAdvance(StepNetwork, d) {
		t.Fatal("same NIC must fail Isolated")
	}
	d.Hardware.NICCount = 1
	d.Hardware.NICs = []string{"ens3"}
	d.Network.DataNIC = "ens4"
	if CanAdvance(StepNetwork, d) {
		t.Fatal("one NIC must fail Isolated")
	}
	d.Hardware = GoldenHardware()
	d.Network.MgmtNIC = "ens3"
	d.Network.DataNIC = "ens4"
	d.Network.MgmtAddr = "192.0.2.10/24"
	d.Network.DataAddr = "192.0.2.11/24"
	if !CanAdvance(StepNetwork, d) {
		t.Fatalf("two NICs should pass: %+v", ValidateStep(StepNetwork, d))
	}
}

func TestRejectUnspecifiedBind(t *testing.T) {
	d := GoldenDraft(GoldenHardware())
	d.Network.MgmtAddr = "0.0.0.0/24"
	if CanAdvance(StepNetwork, d) {
		t.Fatal("0.0.0.0 must be rejected")
	}
}

func TestAccountsRejectAdminAndMatchingPasswords(t *testing.T) {
	d := GoldenDraft(GoldenHardware())
	d.Accounts.AdminUser = "admin"
	if CanAdvance(StepAccounts, d) {
		t.Fatal("admin username must fail")
	}
	d.Accounts.AdminUser = "it.security"
	d.Accounts.ConsolePassword = d.Accounts.AdminPassword
	if CanAdvance(StepAccounts, d) {
		t.Fatal("matching passwords must fail")
	}
	d.Accounts.ConsolePassword = "BatteryStaple2"
	if !CanAdvance(StepAccounts, d) {
		t.Fatalf("golden accounts should pass: %+v", ValidateStep(StepAccounts, d))
	}
}

func TestDirectoryAndAlertsSkip(t *testing.T) {
	d := GoldenDraft(GoldenHardware())
	d.Directory.Skipped = true
	d.Alerts.Skipped = true
	if !CanAdvance(StepDirectory, d) || !CanAdvance(StepAlerts, d) {
		t.Fatal("skip must allow advance")
	}
	d.Directory.Skipped = false
	d.Directory.URL = "https://dc.example"
	if CanAdvance(StepDirectory, d) {
		t.Fatal("non-ldap URL must fail")
	}
}

func TestFakeProbeDoesNotTouchNetwork(t *testing.T) {
	p := FakeProbe{PingOK: false, DNSOK: true, UpdateOK: true, Detail: "down"}
	got := p.Check(Draft{})
	if got.PingOK || !got.DNSOK {
		t.Fatalf("%+v", got)
	}
}

func TestPasswordStrength(t *testing.T) {
	if PasswordStrength("") != 0 || PasswordStrength("short") != 1 {
		t.Fatal("empty/short")
	}
	if PasswordStrength("CorrectHorse1") < 2 {
		t.Fatal("expected ok/strong")
	}
}
