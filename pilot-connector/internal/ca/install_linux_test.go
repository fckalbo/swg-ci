//go:build linux

package ca

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// W7-LINUX R2 made Install on Linux say what is true afterwards; W7-LINUX L3 makes it do the job as
// the root service: the agent's own anchor file per CA, update-ca-certificates run directly (never
// sudo), the bundle read back, nothing written that the trust manifest does not list. All on the
// fake host (linux_fakes_test.go): no real sudo, no real trust store.

func TestLinuxInstallWithoutATrustStoreToolIsRefusedAsUnsupported(t *testing.T) {
	f := newFakeLinux(t)
	if err := os.Remove(f.path(debianTool)); err != nil {
		t.Fatal(err)
	}
	ca := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	err := Install(ca.path, true)
	var r *pin.Refusal
	if !errors.As(err, &r) || r.Code != "ca:unsupported_os" {
		t.Fatalf("no tool can change the system trust store: want refusal ca:unsupported_os, got %v", err)
	}
	if len(f.commands()) != 0 || f.bundleHolds(ca.der) {
		t.Fatalf("nothing may change: ran %q", f.commands())
	}
}

func TestLinuxInstallWithoutSystemIsNotSuccess(t *testing.T) {
	f := newFakeLinux(t)
	ca := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	// It copied the CA under $HOME and said "OK: CA path saved"; nothing on the system reads that copy.
	if err := Install(ca.path, false); err == nil {
		t.Fatal("only a per-user copy was made: Install must not return nil")
	}
	if len(f.commands()) != 0 || len(f.anchorFiles()) != 0 {
		t.Fatalf("without --system nothing is changed: ran %q, anchors %q", f.commands(), f.anchorFiles())
	}
}

func TestLinuxInstallThatChangesNothingIsNotSuccess(t *testing.T) {
	f := newFakeLinux(t)
	f.storeOK = "noop"
	ca := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	if err := Install(ca.path, true); err == nil {
		t.Fatalf("update-ca-certificates exited 0 but the CA is not in the system store: Install must fail (ran %q)", f.commands())
	}
	if ok, _ := VerifyTrusted(ca.path); ok {
		t.Fatal("stand-in bundle changed")
	}
}

func TestLinuxInstallThatFailsIsNotSuccess(t *testing.T) {
	f := newFakeLinux(t)
	f.storeOK = "fail"
	ca := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	if err := Install(ca.path, true); err == nil || !strings.Contains(err.Error(), "update-ca-certificates") {
		t.Fatalf("update-ca-certificates failed: Install must fail and name it, got %v", err)
	}
}

func TestLinuxInstallThatWorksIsSuccess(t *testing.T) {
	f := newFakeLinux(t)
	ca := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	if err := Install(ca.path, true); err != nil {
		t.Fatalf("the CA reached the system store: Install must succeed, got %v (ran %q)", err, f.commands())
	}
	if ok, detail := VerifyTrusted(ca.path); !ok {
		t.Fatalf("not trusted after install: %s", detail)
	}
	// As the root service: the store tool itself, by absolute path. Never sudo, never p11-kit
	// `trust anchor` (no RHEL code now), never certutil on the service's own home.
	if got := f.commands(); len(got) != 1 || got[0] != debianTool {
		t.Fatalf("privileged commands: got %q, want only %s", got, debianTool)
	}
	want := []string{"amastan-ca-" + ca.sum[:16] + ".crt"}
	if got := f.anchorFiles(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("anchor folder: got %q, want the agent's own file %q", got, want)
	}
	if got := f.read(debianAnchorDir + "/" + want[0]); got != string(ca.pem) {
		t.Fatalf("anchor file does not hold the CA as PEM:\n%s", got)
	}
}

func TestLinuxInstallAsNonRootChangesNothing(t *testing.T) {
	f := newFakeLinux(t)
	f.euid = 1000
	ca := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	err := Install(ca.path, true)
	if err == nil || !strings.Contains(err.Error(), "root") {
		t.Fatalf("a non-root caller must be told it needs root, got %v", err)
	}
	if len(f.commands()) != 0 || len(f.anchorFiles()) != 0 {
		t.Fatalf("a non-root caller changed something: ran %q, anchors %q", f.commands(), f.anchorFiles())
	}
	if _, err := os.Stat(manifestPath()); !os.IsNotExist(err) {
		t.Fatalf("nothing added, nothing recorded: manifest %v", err)
	}
}

func TestLinuxInstallRefusesACertificateThatIsNotACA(t *testing.T) {
	f := newFakeLinux(t)
	leaf := makeCert(t, "www.example.test", "appliance-ca.crt", false)
	if err := Install(leaf.path, true); err == nil {
		t.Fatal("a leaf certificate must not become a trust anchor")
	}
	if len(f.anchorFiles()) != 0 || len(f.commands()) != 0 {
		t.Fatalf("a leaf certificate was written: anchors %q ran %q", f.anchorFiles(), f.commands())
	}
}

// The trust enforcer installs the live CAs on every apply (every reconcile tick that has a CA
// action): the store is rebuilt only when something changed.
func TestLinuxInstallDoesNotRebuildTheStoreWhenNothingChanged(t *testing.T) {
	f := newFakeLinux(t)
	ca := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	if err := Install(ca.path, true); err != nil {
		t.Fatal(err)
	}
	f.resetCommands()
	if err := Install(ca.path, true); err != nil {
		t.Fatal(err)
	}
	if got := f.commands(); len(got) != 0 {
		t.Fatalf("second install of the same CA ran %q", got)
	}
	// Someone deleted the agent's file: the next install puts it back and rebuilds.
	if err := os.Remove(filepath.Join(f.path(debianAnchorDir), caFileName(ca.sum))); err != nil {
		t.Fatal(err)
	}
	_ = f.rebuildBundle()
	if ok, _ := VerifyTrusted(ca.path); ok {
		t.Fatal("the CA left the store: ca_ok must be false")
	}
	if err := Install(ca.path, true); err != nil {
		t.Fatalf("repair: %v", err)
	}
	if got := f.commands(); len(got) != 1 || got[0] != debianTool {
		t.Fatalf("repair ran %q, want one rebuild", got)
	}
}

func TestLinuxInstallKeepsBothTheApplianceAndTheInterceptionCA(t *testing.T) {
	newFakeLinux(t)
	appliance := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	interception := newTestCA(t, InterceptionCACN, "interception-ca.crt")
	for _, ca := range []testCA{appliance, interception} {
		if err := Install(ca.path, true); err != nil {
			t.Fatalf("install %s: %v", filepath.Base(ca.path), err)
		}
	}
	for _, ca := range []testCA{appliance, interception} {
		if ok, detail := VerifyTrusted(ca.path); !ok {
			t.Fatalf("%s left the system store when the other CA was installed: %s", filepath.Base(ca.path), detail)
		}
	}
}

// Every file the agent writes is in the trust manifest, written before the change. The per-user
// copy under $HOME (read by nothing) and root's own NSS database are gone.
func TestLinuxInstallWritesOnlyWhatItsManifestLists(t *testing.T) {
	f := newFakeLinux(t)
	f.installFirefox("firefox (snap)")
	ca := newTestCA(t, ApplianceCACN, "appliance-ca.crt")
	if err := Install(ca.path, true); err != nil {
		t.Fatal(err)
	}
	var written []string
	_ = filepath.WalkDir(f.root, func(path string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			written = append(written, strings.TrimPrefix(path, f.root))
		}
		return nil
	})
	sort.Strings(written)
	pre := map[string]bool{debianTool: true, debianBundle: true, "/snap/firefox/current": true}
	entries, err := TrustInstallManifest()
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, e := range entries {
		listed[e.Path] = true
	}
	for _, w := range written {
		if !pre[w] && !listed[w] {
			t.Errorf("%s was written but the trust manifest does not list it (manifest %+v)", w, entries)
		}
	}
	home, _ := os.UserHomeDir()
	if _, err := os.Stat(filepath.Join(home, ".local", "share", "ca-certificates")); !os.IsNotExist(err) {
		t.Errorf("a per-user copy under $HOME was made (%v): nothing reads it", err)
	}
	if _, err := os.Stat(filepath.Join(state.Dir(), trustManifestFile)); err != nil {
		t.Errorf("no trust manifest: %v", err)
	}
}
