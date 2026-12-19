package domain_test

import (
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
)

// W5 WIN11 sitting: the live interception CA can appear or change while the appliance CA stays.
func TestComputeDiffInstallsAnInterceptionCAThePCDoesNotTrust(t *testing.T) {
	appliance := pintest.CAPEM(t, "Amastan Appliance CA")
	inter := pintest.CAPEM(t, "Amastan Interception CA")
	rotated := pintest.CAPEM(t, "Amastan Interception CA")
	appFP, _ := domain.CertFingerprintSHA256(appliance)
	interFP, _ := domain.CertFingerprintSHA256(inter)
	rotatedFP, _ := domain.CertFingerprintSHA256(rotated)
	desired := domain.DesiredState{Version: 1, DNS: domain.DNSPolicy{Mode: "none"},
		Trust: domain.TrustPolicy{CAFingerprint: appFP, CACertPEM: string(appliance), InterceptionCAPEM: string(inter)}}
	base := domain.ObservedState{CATrusted: true, CAFingerprint: appFP, ProxyMode: "none", DNSMode: "none", AppliedVersion: 1}

	installs := func(obs domain.ObservedState) bool {
		for _, a := range domain.ComputeDiff(desired, obs).Actions {
			if a.Type == domain.ActionInstallCA {
				return true
			}
		}
		return false
	}
	missing := base
	if !installs(missing) {
		t.Fatal("an interception CA the PC never installed must be installed")
	}
	found := false
	for _, d := range domain.ComputeDiff(desired, missing).Drift {
		found = found || d == "interception_ca_missing"
	}
	if !found {
		t.Fatalf("drift: %v", domain.ComputeDiff(desired, missing).Drift)
	}
	have := base
	have.InterceptionCAFingerprint = strings.ToLower(interFP)
	if installs(have) {
		t.Fatal("the trusted interception CA must not be installed again every tick")
	}
	old := base
	old.InterceptionCAFingerprint = rotatedFP
	if !installs(old) {
		t.Fatal("a changed interception CA must be installed")
	}
	desired.Trust.InterceptionCAPEM = ""
	if installs(base) {
		t.Fatal("no interception CA offered: nothing to install")
	}
	desired.Trust.InterceptionCAPEM = "not a certificate"
	if installs(base) {
		t.Fatal("an unreadable interception PEM must not loop an install")
	}
}
