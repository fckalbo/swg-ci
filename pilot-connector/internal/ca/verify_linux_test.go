//go:build linux

package ca

import (
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// W7-LINUX P1a: ca_ok on Linux must mean "this exact certificate is trusted", never "a file
// exists". W7-LINUX L3: trusted by EVERY target the agent puts CAs in: the system store, the policy
// of each installed Firefox, and the Chrome-family NSS databases of each signed-in desktop user.

func TestLinuxVerifyRefusesAFileThatIsNotACertificate(t *testing.T) {
	newFakeLinux(t)
	path := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(path, []byte("not a certificate\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if ok, detail := VerifyTrusted(path); ok {
		t.Fatalf("a text file must not read as a trusted CA (gap probe P02), got ok detail=%q", detail)
	}
}

func TestLinuxVerifyRefusesACertificateTheSystemStoreDoesNotHold(t *testing.T) {
	newFakeLinux(t)
	ca := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	ok, detail := VerifyTrusted(ca.path)
	if ok {
		t.Fatalf("a CA file the system store does not hold must not be ok, got detail=%q", detail)
	}
	if detail == "" {
		t.Fatal("a refusal must say why")
	}
}

func TestLinuxVerifyIgnoresTheUserCopy(t *testing.T) {
	newFakeLinux(t)
	home, _ := os.UserHomeDir()
	userDir := filepath.Join(home, ".local", "share", "ca-certificates")
	if err := os.MkdirAll(userDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ca := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	if err := os.WriteFile(filepath.Join(userDir, "ai-swg-pilot-ca.crt"), ca.pem, 0o644); err != nil {
		t.Fatal(err)
	}
	if ok, detail := VerifyTrusted(""); ok {
		t.Fatalf("the per-user copy is not the system trust store, got ok detail=%q", detail)
	}
	if ok, detail := VerifyTrusted(ca.path); ok {
		t.Fatalf("a CA present only as the per-user copy must not be ok, got detail=%q", detail)
	}
}

// The positive case on a real-world bundle: this host's own (read only), copied into the fake root.
func TestLinuxVerifyAcceptsACertificateTheSystemStoreHolds(t *testing.T) {
	raw, err := os.ReadFile(debianBundle)
	if err != nil {
		t.Skipf("no Debian/Ubuntu system bundle on this host: %v", err)
	}
	f := newFakeLinux(t)
	f.mkfile(debianBundle, string(raw))
	var first *pem.Block
	for rest := raw; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type == "CERTIFICATE" {
			first = b
			break
		}
	}
	if first == nil {
		t.Skip("system bundle holds no certificate")
	}
	path := filepath.Join(t.TempDir(), "held.crt")
	if err := os.WriteFile(path, pem.EncodeToMemory(first), 0o644); err != nil {
		t.Fatal(err)
	}
	if ok, detail := VerifyTrusted(path); !ok {
		t.Fatalf("a CA the system bundle holds must be ok, got detail=%q", detail)
	}
}

// Firefox reads its policy, not the system store: with Firefox installed and the policy missing,
// the CA is not trusted everywhere.
func TestLinuxCAOKNeedsTheFirefoxPolicyWhenFirefoxIsInstalled(t *testing.T) {
	f := newFakeLinux(t)
	ca := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	if err := Install(ca.path, true); err != nil {
		t.Fatal(err)
	}
	f.installFirefox("firefox (deb)") // installed after the CA: its policy does not have it yet
	ok, detail := VerifyTrusted(ca.path)
	if ok || !strings.Contains(detail, "Firefox") {
		t.Fatalf("system store only, Firefox without the policy: want not ok naming Firefox, got ok=%v %q", ok, detail)
	}
	if err := Install(ca.path, true); err != nil {
		t.Fatalf("repair adds the policy: %v", err)
	}
	if ok, detail := VerifyTrusted(ca.path); !ok {
		t.Fatalf("after repair: %s", detail)
	}
}

// Chrome and Chromium read the user's NSS database. A signed-in desktop user whose session helper
// has not reported the CA keeps ca_ok false and says why (the uid).
func TestLinuxCAOKNeedsEverySignedInUsersNSS(t *testing.T) {
	f := newFakeLinux(t)
	ca := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	f.uids = []uint32{1000}

	// Install does the machine-wide part and succeeds: an error here would stop the shared enforcer
	// before the interception CA (internal/app TestLinuxDesktopUserWithoutTheHelperStillGetsEveryCAMachineWide).
	if err := Install(ca.path, true); err != nil {
		t.Fatalf("the machine-wide part is done, the per-user part is the helper's: %v", err)
	}
	if !f.bundleHolds(ca.der) {
		t.Fatal("the system store part must be done")
	}
	if ok, detail := VerifyTrusted(ca.path); ok || !strings.Contains(detail, "uid 1000") {
		t.Fatalf("no NSS report for the signed-in user: ca_ok must be false and name uid 1000, got ok=%v %q", ok, detail)
	}

	db := NSSDatabase{Browser: "chrome/chromium (deb)", Path: "/home/u/.pki/nssdb", Install: true}
	f.report(t, 1000, NSSReport{Databases: []NSSDatabase{db}})
	if ok, detail := VerifyTrusted(ca.path); ok || !strings.Contains(detail, "does not trust it") {
		t.Fatalf("a report without this CA: want not ok, got ok=%v %q", ok, detail)
	}

	db.Trusted = []string{ca.sum}
	f.report(t, 1000, NSSReport{Databases: []NSSDatabase{db}})
	if ok, detail := VerifyTrusted(ca.path); !ok {
		t.Fatalf("every target holds it: %s", detail)
	}
	if err := Install(ca.path, true); err != nil {
		t.Fatalf("every target holds it, Install must succeed: %v", err)
	}

	// A second user signs in: their browsers are not checked yet.
	f.uids = []uint32{1000, 1001}
	if ok, detail := VerifyTrusted(ca.path); ok || !strings.Contains(detail, "uid 1001") {
		t.Fatalf("second user without a report: got ok=%v %q", ok, detail)
	}
	f.uids = []uint32{1000}

	// The helper stopped reporting: an old report proves nothing.
	f.now = f.now.Add(nssReportMaxAge + time.Second)
	if ok, detail := VerifyTrusted(ca.path); ok || !strings.Contains(detail, "older than") {
		t.Fatalf("stale report: got ok=%v %q", ok, detail)
	}
	f.report(t, 1000, NSSReport{Databases: []NSSDatabase{{Browser: db.Browser, Path: db.Path, Install: true, Error: "certutil is not installed (package libnss3-tools)"}}})
	if ok, detail := VerifyTrusted(ca.path); ok || !strings.Contains(detail, "libnss3-tools") {
		t.Fatalf("helper could not check: got ok=%v %q", ok, detail)
	}
	// A Firefox profile in the report (removal only) does not count either way.
	f.report(t, 1000, NSSReport{Databases: []NSSDatabase{{Browser: "firefox profile", Path: "/home/u/.mozilla/firefox/x"}}})
	if ok, detail := VerifyTrusted(ca.path); !ok {
		t.Fatalf("no Chrome-family database for this user: %s", detail)
	}
}

func TestLinuxCAOKFailsWhenTheSignedInUsersAreUnknown(t *testing.T) {
	f := newFakeLinux(t)
	ca := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	if err := Install(ca.path, true); err != nil {
		t.Fatal(err)
	}
	f.sessErr = errors.New("loginctl: exit status 1")
	if ok, detail := VerifyTrusted(ca.path); ok || !strings.Contains(detail, "unknown") {
		t.Fatalf("cannot list signed-in users: must not be ok, got ok=%v %q", ok, detail)
	}
}

// The helper's uid is the socket's (SO_PEERCRED), never one the report names; a report under one
// uid never counts for another.
func TestLinuxNSSReportIsFiledUnderTheCallersUID(t *testing.T) {
	f := newFakeLinux(t)
	ca := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	if err := Install(ca.path, true); err != nil {
		t.Fatal(err)
	}
	f.uids = []uint32{1001}
	f.report(t, 1000, NSSReport{Databases: []NSSDatabase{{Browser: "chrome/chromium (deb)", Path: "/x", Install: true, Trusted: []string{ca.sum}}}})
	if ok, _ := VerifyTrusted(ca.path); ok {
		t.Fatal("uid 1000's report counted for uid 1001")
	}
	big := NSSReport{}
	for i := 0; i < nssMaxDatabases+1; i++ {
		big.Databases = append(big.Databases, NSSDatabase{Path: "/x"})
	}
	if err := RecordNSSReport(1001, big); err == nil {
		t.Fatal("an oversized report must be refused")
	}
}

// Uninstall is how the agent takes back a CA it installed. A CA it did not add is never touched.
func TestLinuxUninstallRefusesACANotAddedByTheAgent(t *testing.T) {
	f := newFakeLinux(t)
	foreign := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	f.mkfile(debianAnchorDir+"/customer-appliance.crt", string(foreign.pem))
	_ = f.rebuildBundle()
	f.resetCommands()
	if err := Uninstall(foreign.pem); err == nil || !strings.Contains(err.Error(), "not added by this agent") {
		t.Fatalf("a CA the agent did not add: want a refusal, got %v", err)
	}
	if !f.bundleHolds(foreign.der) || len(f.commands()) != 0 {
		t.Fatalf("a CA the agent did not add was touched: ran %q", f.commands())
	}
}

func TestLinuxUninstallRemovesTheAgentsCA(t *testing.T) {
	f := newFakeLinux(t)
	f.installFirefox("firefox-esr (deb)")
	ca := newTestCA(t, ApplianceCACN, "appliance-ca-next.crt")
	if err := Install(ca.path, true); err != nil {
		t.Fatal(err)
	}
	if err := Uninstall(ca.pem); err != nil {
		t.Fatalf("Uninstall of a CA the agent added: %v", err)
	}
	if f.bundleHolds(ca.der) || len(f.anchorFiles()) != 0 {
		t.Fatalf("still in the system store: anchors %q", f.anchorFiles())
	}
	if ok, _ := policyHolds("/etc/firefox-esr/policies/policies.json", ca.der); ok {
		t.Fatal("still in the Firefox ESR policy")
	}
	if _, err := os.Stat(f.path("/etc/firefox-esr/policies/" + caFileName(ca.sum))); !os.IsNotExist(err) {
		t.Fatal("the Firefox copy of the CA is still there")
	}
	order, err := CurrentNSSOrder()
	if err != nil {
		t.Fatal(err)
	}
	if len(order.Trust) != 0 || len(order.Remove) != 1 || order.Remove[0].SHA256 != ca.sum {
		t.Fatalf("session helpers must be ordered to take it out of users' NSS: %+v", order)
	}
	if err := Uninstall(ca.pem); err == nil {
		t.Fatal("a second Uninstall has nothing of the agent's left to remove: must say so")
	}
}

// A file under the agent's name that someone changed is no longer the agent's: never deleted.
func TestLinuxUninstallLeavesAFileSomeoneChanged(t *testing.T) {
	f := newFakeLinux(t)
	ca := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	other := newTestCA(t, "Customer Root", "x.crt")
	if err := Install(ca.path, true); err != nil {
		t.Fatal(err)
	}
	name := debianAnchorDir + "/" + caFileName(ca.sum)
	f.mkfile(name, string(other.pem))
	err := Uninstall(ca.pem)
	if err == nil {
		t.Fatal("the agent's file holds another certificate now: Uninstall must not report success")
	}
	if got := f.read(name); got != string(other.pem) {
		t.Fatal("a file holding a certificate the agent did not add was changed or deleted")
	}
}
