//go:build linux

package ca

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// W7-LINUX L3 item 2: Chrome / Chromium trust per-user NSS databases. ApplyNSS is the logic the
// session helper (L4) runs as the user; here with a fake certutil (fakeNSS).

func orderOf(cas ...testCA) NSSOrder {
	o := NSSOrder{Trust: []NSSCA{}}
	for _, c := range cas {
		o.Trust = append(o.Trust, NSSCA{SHA256: c.sum, PEM: string(c.pem)})
	}
	return o
}

func chromeDB(home string) string { return filepath.Join(home, ".pki", "nssdb") }

func TestLinuxNSSTrustsEachCAUnderItsOwnNicknameForWebsitesOnly(t *testing.T) {
	f := newFakeLinux(t)
	home := t.TempDir()
	f.nss.open(t, chromeDB(home))
	appliance := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	next := newTestCA(t, ApplianceCACN, "appliance-ca-next.crt") // same name, another key: a rotation
	inter := newTestCA(t, InterceptionCACN, "interception-ca.crt")
	interNext := newTestCA(t, InterceptionCACN, "interception-ca-next.crt")

	rep := ApplyNSS(context.Background(), f.nss, home, orderOf(appliance, next, inter, interNext))
	if len(rep.Databases) != 1 || rep.Databases[0].Error != "" {
		t.Fatalf("report: %+v", rep)
	}
	db := rep.Databases[0]
	nicks := map[string]bool{}
	for _, ca := range []testCA{appliance, next, inter, interNext} {
		nick, trust, ok := f.nss.holds(chromeDB(home), ca.der)
		if !ok || trust != "C,," {
			t.Fatalf("%s: held=%v trust=%q, want trusted for websites only (C,,)", filepath.Base(ca.path), ok, trust)
		}
		if nick != nssNickname(ca.sum) {
			t.Fatalf("nickname %q, want %q", nick, nssNickname(ca.sum))
		}
		nicks[nick] = true
		if !containsStr(db.Trusted, ca.sum) || !containsStr(db.Added, ca.sum) {
			t.Fatalf("report does not say %s is trusted and added: %+v", short(ca.sum), db)
		}
	}
	if len(nicks) != 4 {
		t.Fatalf("four CAs, %d nicknames", len(nicks))
	}

	// Again: nothing to add, everything read back.
	f.nss.calls = nil
	rep = ApplyNSS(context.Background(), f.nss, home, orderOf(appliance, next, inter, interNext))
	for _, c := range f.nss.calls {
		if strings.HasPrefix(c, "-A") || strings.HasPrefix(c, "-D") {
			t.Fatalf("second pass changed the database: %q", c)
		}
	}
	if len(rep.Databases[0].Trusted) != 4 || len(rep.Databases[0].Added) != 0 {
		t.Fatalf("second pass: %+v", rep.Databases[0])
	}
}

// A user who set the agent's CA to untrusted, or deleted it, gets it back on the next pass.
func TestLinuxNSSRepairsTrustTheUserTookAway(t *testing.T) {
	f := newFakeLinux(t)
	home := t.TempDir()
	f.nss.open(t, chromeDB(home))
	ca := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	f.nss.put(chromeDB(home), nssNickname(ca.sum), ",,", ca.der)
	rep := ApplyNSS(context.Background(), f.nss, home, orderOf(ca))
	if _, trust, _ := f.nss.holds(chromeDB(home), ca.der); trust != "C,," || !containsStr(rep.Databases[0].Trusted, ca.sum) {
		t.Fatalf("untrusted CA not repaired: trust %q report %+v", trust, rep.Databases[0])
	}
}

// NSS may file a CA under the nickname of an earlier one with the same subject: the check is by
// the certificate's bytes, so it still counts.
func TestLinuxNSSChecksByCertificateNotByNickname(t *testing.T) {
	f := newFakeLinux(t)
	f.nss.mergeSubject = true
	home := t.TempDir()
	f.nss.open(t, chromeDB(home))
	a := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	b := newTestCA(t, ApplianceCACN, "appliance-ca-next.crt")
	rep := ApplyNSS(context.Background(), f.nss, home, orderOf(a, b))
	if db := rep.Databases[0]; !containsStr(db.Trusted, a.sum) || !containsStr(db.Trusted, b.sum) {
		t.Fatalf("both CAs are in the database (one under the other's nickname): %+v", db)
	}
}

func TestLinuxNSSCreatesTheDatabaseOnlyForAnInstalledBrowser(t *testing.T) {
	f := newFakeLinux(t)
	home := t.TempDir()
	ca := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	rep := ApplyNSS(context.Background(), f.nss, home, orderOf(ca))
	if len(rep.Databases) != 0 || len(f.nss.calls) != 0 {
		t.Fatalf("no Chrome-family browser and no database: nothing to do, got %+v calls %q", rep, f.nss.calls)
	}
	if _, err := os.Stat(filepath.Join(home, ".pki")); !os.IsNotExist(err) {
		t.Fatal("a database was created for a browser that is not installed")
	}
	f.mkfile("/opt/google/chrome/chrome", "")
	rep = ApplyNSS(context.Background(), f.nss, home, orderOf(ca))
	if len(rep.Databases) != 1 || !rep.Databases[0].Created || !containsStr(rep.Databases[0].Trusted, ca.sum) {
		t.Fatalf("Chrome installed, never run: the database is created and trusts the CA, got %+v", rep)
	}
	if info, err := os.Stat(chromeDB(home)); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("database folder: %v %v", info, err)
	}
}

func TestLinuxNSSCoversTheChromiumSnap(t *testing.T) {
	f := newFakeLinux(t)
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "snap", "chromium", "current"), 0o755); err != nil {
		t.Fatal(err)
	}
	ca := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	rep := ApplyNSS(context.Background(), f.nss, home, orderOf(ca))
	snapDB := filepath.Join(home, "snap", "chromium", "current", ".pki", "nssdb")
	if len(rep.Databases) != 1 || rep.Databases[0].Path != snapDB || !containsStr(rep.Databases[0].Trusted, ca.sum) {
		t.Fatalf("Chromium snap database: %+v", rep)
	}
}

// The helper takes an order only from the root service, and still refuses what is not a CA or not
// the certificate the order names.
func TestLinuxNSSRefusesAnOrderEntryThatIsNotWhatItSays(t *testing.T) {
	f := newFakeLinux(t)
	home := t.TempDir()
	f.nss.open(t, chromeDB(home))
	ca := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	leaf := makeCert(t, "www.example.test", "leaf.crt", false)
	other := newTestCA(t, "Other", "other.crt")
	order := NSSOrder{Trust: []NSSCA{
		{SHA256: leaf.sum, PEM: string(leaf.pem)},
		{SHA256: ca.sum, PEM: string(other.pem)},
		{SHA256: other.sum, PEM: "garbage"},
	}}
	rep := ApplyNSS(context.Background(), f.nss, home, order)
	if f.nss.count(chromeDB(home)) != 0 {
		t.Fatal("something that was not what the order said was added")
	}
	if len(rep.Invalid) != 3 {
		t.Fatalf("three refusals expected: %q", rep.Invalid)
	}
}

// Removal: only what the order removes (CAs the agent took out of the machine), never a
// certificate under a nickname it shares with another, never a foreign certificate. Firefox
// profiles are cleaned too (Firefox keeps what a policy installed), but nothing is added there.
func TestLinuxNSSRemovesOnlyTheAgentsCAs(t *testing.T) {
	f := newFakeLinux(t)
	home := t.TempDir()
	chrome := chromeDB(home)
	profile := filepath.Join(home, ".mozilla", "firefox", "abcd.default-release")
	f.nss.open(t, chrome)
	f.nss.open(t, profile)
	keep := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	dropped := newTestCA(t, ApplianceCACN, "appliance-ca-next.crt")
	shared := newTestCA(t, InterceptionCACN, "interception-ca-next.crt")
	customer := newTestCA(t, "Customer Root", "customer.crt")
	lookalike := newTestCA(t, ApplianceCACN, "old.crt")

	f.nss.put(chrome, nssNickname(keep.sum), "C,,", keep.der)
	f.nss.put(chrome, nssNickname(dropped.sum), "C,,", dropped.der)
	f.nss.put(chrome, "Customer Root", "C,,", customer.der)
	f.nss.put(chrome, "two certs", "C,,", shared.der)
	f.nss.put(chrome, "two certs", "C,,", customer.der)
	f.nss.put(chrome, "Amastan Appliance CA", "C,,", lookalike.der)
	f.nss.put(profile, "Amastan Appliance CA #2", "CT,C,C", dropped.der)

	order := orderOf(keep)
	order.Remove = []NSSCA{{SHA256: dropped.sum}, {SHA256: shared.sum}}
	rep := ApplyNSS(context.Background(), f.nss, home, order)

	if _, _, ok := f.nss.holds(chrome, dropped.der); ok {
		t.Fatal("dropped CA still in Chrome's database")
	}
	if _, _, ok := f.nss.holds(profile, dropped.der); ok {
		t.Fatal("dropped CA still in the Firefox profile")
	}
	for _, c := range []testCA{keep, customer, lookalike, shared} {
		if _, _, ok := f.nss.holds(chrome, c.der); !ok {
			t.Fatalf("%s was removed", filepath.Base(c.path))
		}
	}
	if _, _, ok := f.nss.holds(profile, keep.der); ok {
		t.Fatal("a CA was added to a Firefox profile (Firefox installs from its policy)")
	}
	if !containsSub(rep.Left, `"two certs" holds 2 certificates`) {
		t.Fatalf("the shared nickname must be listed under Left: %q", rep.Left)
	}
	if !containsSub(rep.Left, lookalike.sum[:16]) {
		t.Fatalf("the appliance-named look-alike must be listed under Left: %q", rep.Left)
	}
	if containsSub(rep.Left, customer.sum[:16]) {
		t.Fatalf("a customer CA with another name is not a look-alike: %q", rep.Left)
	}
	var chromeRep NSSDatabase
	for _, db := range rep.Databases {
		if db.Path == chrome {
			chromeRep = db
		}
	}
	if !containsStr(chromeRep.Removed, dropped.sum) || chromeRep.NotRemoved[shared.sum] == "" {
		t.Fatalf("Chrome report: %+v", chromeRep)
	}
}

func TestLinuxNSSWithoutCertutilSaysSo(t *testing.T) {
	newFakeLinux(t) // no /usr/bin/certutil on the fake host
	home := t.TempDir()
	if err := os.MkdirAll(chromeDB(home), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(chromeDB(home), "cert9.db"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ca := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	rep := ApplyNSS(context.Background(), ExecCertutil{}, home, orderOf(ca))
	if len(rep.Databases) != 1 || !strings.Contains(rep.Databases[0].Error, "libnss3-tools") {
		t.Fatalf("no certutil: the report must say so, got %+v", rep)
	}
}

// The order the service sends: every CA the agent put in the machine's stores, each under its own
// nickname; the ones it took out, to remove.
func TestLinuxNSSOrderFollowsTheTrustManifest(t *testing.T) {
	newFakeLinux(t)
	a := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	n := newTestCA(t, ApplianceCACN, "appliance-ca-next.crt")
	for _, c := range []testCA{a, n} {
		if err := Install(c.path, true); err != nil {
			t.Fatal(err)
		}
	}
	if err := Uninstall(n.pem); err != nil {
		t.Fatal(err)
	}
	o, err := CurrentNSSOrder()
	if err != nil {
		t.Fatal(err)
	}
	if len(o.Trust) != 1 || o.Trust[0].SHA256 != a.sum || o.Trust[0].PEM != string(a.pem) || o.Trust[0].Nickname != nssNickname(a.sum) {
		t.Fatalf("trust: %+v", o.Trust)
	}
	if len(o.Remove) != 1 || o.Remove[0].SHA256 != n.sum || o.Remove[0].PEM != "" {
		t.Fatalf("remove: %+v", o.Remove)
	}
	if err := Install(n.path, true); err != nil {
		t.Fatal(err)
	}
	if o, _ = CurrentNSSOrder(); len(o.Trust) != 2 || len(o.Remove) != 0 {
		t.Fatalf("re-added CA must be trusted again: %+v", o)
	}
}
