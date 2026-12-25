package selftest

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

// W9-SEC1 R4 (RULING (CTO) W9-SEC1 ROUND 3): the selftest's install root and its disk-encryption
// requirement come from the environment only under the disposable-VM marker, and so does the fake
// disk reading (AMASTAN_SELFTEST_DISK_USED_PCT: cmd/amastan's CLI tests use it).

func r4Marker(t *testing.T, valid bool) {
	t.Helper()
	marker := filepath.Join(t.TempDir(), "disposable-vm-test")
	if valid {
		if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	if diskencrypt.TestOverridesActive() != valid {
		t.Fatalf("marker valid=%v not in effect: the test cannot verify", valid)
	}
}

func TestTheInstallRootIgnoresAnInheritedValueWithoutTheMarker(t *testing.T) {
	r4Marker(t, false)
	test := t.TempDir()
	t.Setenv("AMASTAN_ROOT", test)
	got := DefaultInstallRoot()
	if got == test {
		t.Fatalf("without the marker the environment chose the install root: %s", got)
	}
	if got != "/opt/amastan" && got != labInstallRoot {
		t.Fatalf("%s is neither the product nor the lab root", got)
	}
}

func TestTheInstallRootHonoursATestValueWithTheMarker(t *testing.T) {
	r4Marker(t, true)
	test := t.TempDir()
	t.Setenv("AMASTAN_ROOT", test)
	if got := DefaultInstallRoot(); got != test {
		t.Fatalf("with the marker got %s, want %s", got, test)
	}
}

func TestDiskEncryptionRequiredFromTheEnvironmentOnlyWithTheMarker(t *testing.T) {
	if fileExists("/etc/amastan/disk-encryption-required") {
		t.Fatal("this host has /etc/amastan/disk-encryption-required: the test cannot verify")
	}
	t.Setenv("AMASTAN_DISK_ENCRYPTION_REQUIRED", "1")
	r4Marker(t, false)
	if diskEncryptionRequired(t.TempDir()) {
		t.Fatal("without the marker the environment set the disk-encryption requirement")
	}
	r4Marker(t, true)
	if !diskEncryptionRequired(t.TempDir()) {
		t.Fatal("with the marker the test requirement was not honoured")
	}
}

func TestTheDiskReadingIsFakedFromTheEnvironmentOnlyWithTheMarker(t *testing.T) {
	t.Setenv("AMASTAN_SELFTEST_DISK_USED_PCT", "99.5")
	r4Marker(t, false)
	if got, err := NewRunner("p", "", "").Statfs("/"); err == nil && got == 99.5 {
		t.Fatal("without the marker the selftest disk reading came from AMASTAN_SELFTEST_DISK_USED_PCT")
	} else if err != nil {
		t.Fatalf("statfs / failed here: %v: the test cannot verify", err)
	}
	r4Marker(t, true)
	if got, err := NewRunner("p", "", "").Statfs("/"); err != nil || got != 99.5 {
		t.Fatalf("with the marker got %v, %v; want the test reading 99.5", got, err)
	}
}
