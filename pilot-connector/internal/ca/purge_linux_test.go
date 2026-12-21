//go:build linux

package ca

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// W7-LINUX L3 items 4 and 5: purge removes only the CAs the agent added, by fingerprint (the
// Windows thumbprint rule, W6-F), from the system store, the Firefox policies and the users' NSS
// databases (as each user, through runuser); appliance-named CAs it did not add are listed under
// Left and kept. TrustInstallManifest gives L1's install manifest its trust entries.

func TestLinuxPurgeRemovesOnlyTheAgentsCAsAndListsLookAlikes(t *testing.T) {
	f := newFakeLinux(t)
	f.installFirefox("firefox (snap)")
	home := t.TempDir()
	f.users[1000] = [2]string{"alice", home}
	f.nss.open(t, chromeDB(home))

	ours := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	oursInter := newTestCA(t, InterceptionCACN, "interception-ca.crt")
	for _, c := range []testCA{ours, oursInter} {
		if err := Install(c.path, true); err != nil {
			t.Fatal(err)
		}
	}
	// The helper ran in alice's session and reported.
	order, err := CurrentNSSOrder()
	if err != nil {
		t.Fatal(err)
	}
	f.report(t, 1000, ApplyNSS(context.Background(), f.nss, home, order))

	// Not the agent's: an earlier lab install's file (W7-LINUX R2 naming), a customer's copy of an
	// appliance-named CA, a customer's unrelated CA, and a customer's Firefox policy entry.
	oldLab := newTestCA(t, ApplianceCACN, "old.crt")
	customerLookAlike := newTestCA(t, "AI-SWG Pilot CA", "pilot.crt")
	customerRoot := newTestCA(t, "Customer Root", "c.crt")
	f.mkfile(debianAnchorDir+"/amastan-appliance-ca.crt", string(oldLab.pem))
	f.mkfile(debianAnchorDir+"/corp/pilot.crt", string(customerLookAlike.pem))
	f.mkfile(debianAnchorDir+"/customer-root.crt", string(customerRoot.pem))
	f.mkfile("/etc/firefox/policies/customer-pilot.crt", string(customerLookAlike.pem))
	doc, _, _ := readPolicies(ffPolicies)
	certs := doc["policies"].(map[string]any)["Certificates"].(map[string]any)
	certs["Install"] = append(certs["Install"].([]any), "/etc/firefox/policies/customer-pilot.crt")
	if err := writePolicies(ffPolicies, doc); err != nil {
		t.Fatal(err)
	}
	// alice also holds a look-alike in her NSS database.
	f.nss.put(chromeDB(home), "AI-SWG Pilot CA", "C,,", customerLookAlike.der)
	_ = f.rebuildBundle()

	res := PurgeTrust(context.Background())
	if len(res.Failed) != 0 {
		t.Fatalf("purge failed: %+v", res)
	}
	for _, c := range []testCA{ours, oursInter} {
		if f.bundleHolds(c.der) {
			t.Fatalf("the agent's CA %s is still in the system store", short(c.sum))
		}
		if ok, _ := policyHolds(ffPolicies, c.der); ok {
			t.Fatalf("the agent's CA %s is still in the Firefox policy", short(c.sum))
		}
		if _, _, ok := f.nss.holds(chromeDB(home), c.der); ok {
			t.Fatalf("the agent's CA %s is still in alice's NSS database", short(c.sum))
		}
	}
	for _, u := range f.nss.asUser {
		if u != "alice" {
			t.Fatalf("certutil ran as %q, want alice (never root on a user's database)", u)
		}
	}
	if len(f.nss.asUser) == 0 {
		t.Fatal("purge did not visit alice's NSS database")
	}
	for _, keep := range []string{"/amastan-appliance-ca.crt", "/corp/pilot.crt", "/customer-root.crt"} {
		if _, err := os.Stat(f.path(debianAnchorDir + keep)); err != nil {
			t.Fatalf("%s was removed: %v", keep, err)
		}
	}
	if _, _, ok := f.nss.holds(chromeDB(home), customerLookAlike.der); !ok {
		t.Fatal("a look-alike in alice's NSS database was removed")
	}
	for _, sum := range []string{oldLab.sum, customerLookAlike.sum} {
		if !containsSub(res.Left, sum[:16]) {
			t.Fatalf("look-alike %s must be listed under Left: %q", sum[:16], res.Left)
		}
	}
	if containsSub(res.Left, customerRoot.sum[:16]) {
		t.Fatalf("a customer CA with another name is not a look-alike: %q", res.Left)
	}
	if !containsSub(res.Left, "/etc/firefox/policies/customer-pilot.crt") {
		t.Fatalf("the customer's Firefox entry must be listed under Left: %q", res.Left)
	}
	list := certificatesOf(readDoc(t, f, ffPolicies))["Install"].([]any)
	if len(list) != 1 || list[0] != "/etc/firefox/policies/customer-pilot.crt" {
		t.Fatalf("Firefox Install after purge = %v: the customer's entry stays", list)
	}
	if _, err := os.Stat(manifestPath()); !os.IsNotExist(err) {
		t.Fatalf("trust manifest must be gone after a complete purge: %v", err)
	}
	if !containsSub(res.Removed, "trust manifest") {
		t.Fatalf("Removed must list the manifest: %q", res.Removed)
	}
}

func TestLinuxPurgeLeavesAFileSomeoneChanged(t *testing.T) {
	f := newFakeLinux(t)
	ca := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	other := newTestCA(t, "Amastan Appliance CA", "x.crt")
	if err := Install(ca.path, true); err != nil {
		t.Fatal(err)
	}
	name := debianAnchorDir + "/" + caFileName(ca.sum)
	f.mkfile(name, string(other.pem))
	res := PurgeTrust(context.Background())
	if f.read(name) != string(other.pem) {
		t.Fatal("a file holding a certificate the agent did not add was removed")
	}
	if !containsSub(res.Left, "changed by someone else") {
		t.Fatalf("must be listed under Left: %+v", res)
	}
}

func TestLinuxPurgeIsRootOnly(t *testing.T) {
	f := newFakeLinux(t)
	ca := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	if err := Install(ca.path, true); err != nil {
		t.Fatal(err)
	}
	f.euid = 1000
	f.resetCommands()
	res := PurgeTrust(context.Background())
	if len(res.Failed) == 0 || len(res.Removed) != 0 || len(f.commands()) != 0 || !f.bundleHolds(ca.der) {
		t.Fatalf("non-root purge changed something: %+v ran %q", res, f.commands())
	}
}

// A manifest the agent cannot read proves nothing: nothing is removed, look-alikes are listed.
func TestLinuxPurgeWithAnUnreadableManifestRemovesNothing(t *testing.T) {
	f := newFakeLinux(t)
	ca := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	if err := Install(ca.path, true); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath(), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := PurgeTrust(context.Background())
	if len(res.Failed) == 0 || !f.bundleHolds(ca.der) || len(f.anchorFiles()) != 1 {
		t.Fatalf("unreadable manifest: nothing may be removed: %+v", res)
	}
	if !containsSub(res.Left, ca.sum[:16]) {
		t.Fatalf("the CA it can no longer prove is the agent's must be listed: %q", res.Left)
	}
	if err := Install(ca.path, true); err == nil {
		t.Fatal("install with an unreadable manifest must refuse: it could not record the change")
	}
}

func TestLinuxTrustInstallManifestListsEveryTrustChange(t *testing.T) {
	f := newFakeLinux(t)
	f.installFirefox("firefox (deb)")
	ca := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	if err := Install(ca.path, true); err != nil {
		t.Fatal(err)
	}
	f.report(t, 1000, NSSReport{})
	entries, err := TrustInstallManifest()
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[string]string{}
	for _, e := range entries {
		if e.Area != "trust" {
			t.Fatalf("area %q", e.Area)
		}
		kinds[e.Kind] = e.Path
	}
	want := map[string]string{
		"trust-manifest":  manifestPath(),
		"system-ca":       debianAnchorDir + "/" + caFileName(ca.sum),
		"firefox-ca-file": "/etc/firefox/policies/" + caFileName(ca.sum),
		"firefox-policy":  ffPolicies,
		"nss-ca":          nssNickname(ca.sum),
		"nss-report":      filepath.Join(nssReportDir(), "1000.json"),
	}
	for k, p := range want {
		if kinds[k] != p {
			t.Errorf("%s: got %q want %q", k, kinds[k], p)
		}
	}
	for _, e := range entries {
		if e.Kind == "system-ca" && (e.SHA256 != ca.sum || !strings.Contains(e.Note, "appliance")) {
			t.Errorf("system-ca entry: %+v", e)
		}
	}
}
