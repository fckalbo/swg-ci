//go:build linux

package ca

import (
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// W7-LINUX L3 item 3: the trust enforcer (internal/engine/trust) and the CA rotation
// (internal/app/ca_rotation.go) are shared with Windows. They install the appliance CA, the next
// CA, the interception CA and the next interception CA from four files, and remove a CA by
// thumbprint when it is dropped, replaced or retired. On Windows the Root store is keyed by
// thumbprint: an install never removes another CA, a removal takes exactly one. Linux must behave
// the same: one file and one NSS nickname per CA, never one per role that the next CA overwrites.
// (The full sequence through the real enforcer is internal/app/ca_rotation_linux_test.go.)

func anchorsFor(cas ...testCA) []string {
	var out []string
	for _, c := range cas {
		out = append(out, caFileName(c.sum))
	}
	sort.Strings(out)
	return out
}

func TestLinuxRotationEachCAHasItsOwnFileAndNickname(t *testing.T) {
	f := newFakeLinux(t)
	appliance := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	next := newTestCA(t, ApplianceCACN, "appliance-ca-next.crt")
	inter := newTestCA(t, InterceptionCACN, "interception-ca.crt")
	interNext := newTestCA(t, InterceptionCACN, "interception-ca-next.crt")
	all := []testCA{appliance, next, inter, interNext}
	for _, c := range all {
		if err := Install(c.path, true); err != nil {
			t.Fatalf("%s: %v", filepath.Base(c.path), err)
		}
	}
	if got, want := f.anchorFiles(), anchorsFor(all...); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("anchor files %q, want one per CA %q", got, want)
	}
	for _, c := range all {
		if ok, detail := VerifyTrusted(c.path); !ok {
			t.Fatalf("%s: %s", filepath.Base(c.path), detail)
		}
	}
	o, err := CurrentNSSOrder()
	if err != nil {
		t.Fatal(err)
	}
	nicks := map[string]bool{}
	for _, x := range o.Trust {
		nicks[x.Nickname] = true
	}
	if len(o.Trust) != 4 || len(nicks) != 4 {
		t.Fatalf("NSS order: %d CAs, %d nicknames; want 4 and 4", len(o.Trust), len(nicks))
	}
	m, err := loadManifest()
	if err != nil {
		t.Fatal(err)
	}
	roles := map[string]string{}
	for _, e := range m.CAs {
		roles[e.SHA256] = strings.Join(e.Roles, ",")
	}
	for c, want := range map[*testCA]string{&appliance: "appliance", &next: "next", &inter: "interception", &interNext: "interception-next"} {
		if roles[c.sum] != want {
			t.Fatalf("manifest role of %s = %q, want %q", filepath.Base(c.path), roles[c.sum], want)
		}
	}
}

// The steps the shared code takes, in order, against the Linux store: what Windows' Root store
// would hold after each step is what the Linux anchor folder holds.
func TestLinuxRotationPromoteAndRetireLikeWindows(t *testing.T) {
	f := newFakeLinux(t)
	bundle := newTestCA(t, ApplianceCACN, "ca.crt") // the installer's bundle CA
	ca1 := newTestCA(t, ApplianceCACN, "appliance-ca-next.crt")
	i1 := newTestCA(t, InterceptionCACN, "interception-ca-next.crt")
	ca2 := newTestCA(t, ApplianceCACN, "appliance-ca-next.crt")
	ca3 := newTestCA(t, ApplianceCACN, "appliance-ca-next.crt")
	i3 := newTestCA(t, InterceptionCACN, "interception-ca-next.crt")
	inst := func(c testCA) {
		t.Helper()
		if err := Install(c.path, true); err != nil {
			t.Fatalf("install %s: %v", short(c.sum), err)
		}
	}
	rm := func(c testCA) {
		t.Helper()
		if err := Uninstall(c.pem); err != nil {
			t.Fatalf("remove %s: %v", short(c.sum), err)
		}
	}
	want := func(step string, cas ...testCA) {
		t.Helper()
		if got, w := f.anchorFiles(), anchorsFor(cas...); strings.Join(got, ",") != strings.Join(w, ",") {
			t.Fatalf("%s: anchors %q, want %q", step, got, w)
		}
		for _, c := range cas {
			if !f.bundleHolds(c.der) {
				t.Fatalf("%s: %s not in the bundle", step, short(c.sum))
			}
		}
	}

	inst(bundle) // applyLive: the bundle CA
	want("enrolled", bundle)
	inst(ca1) // applyNext → stageNext → writeNext
	inst(i1)  // writeNextInterception
	want("staged", bundle, ca1, i1)
	// promoteNextCA: appliance-ca.crt now holds CA 1; the bundle CA was not installed by the agent
	// as a next CA (CAInstalledByAgent=false), so nothing is removed; the next tick installs
	// appliance-ca.crt (= CA 1) and interception-ca.crt (= I1) again: no new file.
	inst(ca1)
	inst(i1)
	want("promoted", bundle, ca1, i1)
	inst(ca2) // second rotation staged
	want("second staged", bundle, ca1, i1, ca2)
	rm(ca1) // promoted: CA 1 came in as a next CA, so it leaves; the bundle CA stays
	want("second promoted", bundle, i1, ca2)
	inst(ca3) // staged, then the appliance aborts:
	inst(i3)
	rm(ca3) // unstageNextCA
	rm(i3)  // dropNextInterception
	want("aborted", bundle, i1, ca2)
	for _, c := range []testCA{ca1, ca3, i3} {
		if f.bundleHolds(c.der) {
			t.Fatalf("%s still trusted after it was removed", short(c.sum))
		}
	}
}
