package setup

import (
	"strings"
	"testing"
)

// F-192: Setup must use the same floor as the console (length 12, common list, no username).
func TestAccountsRefuseShortPasswordLikeConsole(t *testing.T) {
	d := GoldenDraft(GoldenHardware())
	d.Accounts.AdminPassword = "Short1Aa" // 8 chars: old Setup floor accepted this
	d.Accounts.ConsolePassword = "BatteryStaple2"
	issues := validateAccounts(d.Accounts)
	var found bool
	for _, iss := range issues {
		if iss.Field == "admin_pw" && iss.Level == "error" && strings.Contains(strings.ToLower(iss.Message), "12") {
			found = true
		}
	}
	if !found {
		t.Fatalf("8-char password must be refused with a length-12 rule; got %+v", issues)
	}
}

func TestAccountsRefuseCommonPassword(t *testing.T) {
	d := GoldenDraft(GoldenHardware())
	d.Accounts.AdminPassword = "password1234" // on the console common-password list, length 12
	d.Accounts.ConsolePassword = "BatteryStaple2"
	issues := validateAccounts(d.Accounts)
	var found bool
	for _, iss := range issues {
		if iss.Field == "admin_pw" && iss.Level == "error" && strings.Contains(strings.ToLower(iss.Message), "common") {
			found = true
		}
	}
	if !found {
		t.Fatalf("common password must be refused; got %+v", issues)
	}
}

func TestAccountsRefusePasswordContainingUsername(t *testing.T) {
	d := GoldenDraft(GoldenHardware())
	d.Accounts.AdminUser = "it.security"
	d.Accounts.AdminPassword = "xx-it.security-99" // contains username, length >= 12
	d.Accounts.ConsolePassword = "BatteryStaple2"
	issues := validateAccounts(d.Accounts)
	var found bool
	for _, iss := range issues {
		if iss.Field == "admin_pw" && iss.Level == "error" && strings.Contains(strings.ToLower(iss.Message), "username") {
			found = true
		}
	}
	if !found {
		t.Fatalf("password containing username must be refused; got %+v", issues)
	}
}

// F-104: isolated mode with the only default gateway on the management side must warn.
func TestIsolatedOnlyMgmtDefaultRouteWarns(t *testing.T) {
	d := GoldenDraft(GoldenHardware())
	d.Network.Mode = "isolated"
	d.Network.MgmtNIC = "ens3"
	d.Network.DataNIC = "ens4"
	d.Network.MgmtAddr = "192.0.2.10/24"
	d.Network.DataAddr = "198.51.100.10/24"
	d.Network.Gateway = "192.0.2.1" // only on management subnet
	d.Network.InternetVia = "direct"
	issues := validateNetwork(d)
	var found bool
	for _, iss := range issues {
		if iss.Level == "warn" && (strings.Contains(strings.ToLower(iss.Message), "default route") ||
			strings.Contains(strings.ToLower(iss.Message), "management") && strings.Contains(strings.ToLower(iss.Message), "route")) {
			found = true
		}
	}
	if !found {
		t.Fatalf("isolated + gateway only on management must warn; got %+v", issues)
	}
}
