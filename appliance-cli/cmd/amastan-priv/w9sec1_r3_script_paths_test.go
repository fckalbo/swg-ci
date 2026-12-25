package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

// W9-SEC1 R3 (RULING (CTO) W9-SEC1 R2, P2): amastan-priv runs the grow-later and data-disk-enrol
// scripts as root. The script it runs comes from the environment only under the disposable-VM
// marker (diskencrypt.ResolveTestEnv); otherwise it is the installed script, and an inherited
// value is named as ignored.

var privScriptPaths = []struct {
	key       string
	resolve   func() string
	installed []string
}{
	{"AMASTAN_GROW_LATER_SCRIPT", growLaterScriptPath,
		[]string{"/usr/lib/amastan/amastan-grow-later", "/usr/local/lib/amastan/amastan-grow-later"}},
	{"AMASTAN_DATA_DISK_ENROL_SCRIPT", dataDiskEnrolScriptPath,
		[]string{"/usr/lib/amastan/amastan-data-disk-enrol", "/usr/local/lib/amastan/amastan-data-disk-enrol"}},
}

// stderrOf runs fn with os.Stderr captured.
func stderrOf(t *testing.T, fn func() string) (string, string) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stderr
	os.Stderr = w
	got := fn()
	os.Stderr = saved
	_ = w.Close()
	b, _ := io.ReadAll(r)
	_ = r.Close()
	return got, string(b)
}

func withMarker(t *testing.T, valid bool) {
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

func TestPrivScriptPathsIgnoreAnInheritedValueWithoutTheMarker(t *testing.T) {
	withMarker(t, false)
	for _, c := range privScriptPaths {
		test := filepath.Join(t.TempDir(), "test-script")
		t.Setenv(c.key, test)
		got, errOut := stderrOf(t, c.resolve)
		if got == test {
			t.Errorf("%s: the environment chose the script amastan-priv runs: %s", c.key, got)
		}
		if got != c.installed[0] && got != c.installed[1] {
			t.Errorf("%s: %s is not an installed script %v", c.key, got, c.installed)
		}
		if !strings.Contains(errOut, c.key+" from the environment ignored") {
			t.Errorf("%s: the ignored value is not named: %q", c.key, errOut)
		}
	}
}

func TestPrivScriptPathsHonourATestValueWithTheMarker(t *testing.T) {
	withMarker(t, true)
	for _, c := range privScriptPaths {
		test := filepath.Join(t.TempDir(), "test-script")
		t.Setenv(c.key, test)
		got, errOut := stderrOf(t, c.resolve)
		if got != test {
			t.Errorf("%s: with the marker got %s, want the test script %s", c.key, got, test)
		}
		if strings.Contains(errOut, "ignored") {
			t.Errorf("%s: with the marker the value was reported ignored: %q", c.key, errOut)
		}
	}
}

func TestPrivScriptPathsAreTheInstalledOnesWhenNothingIsInherited(t *testing.T) {
	withMarker(t, false)
	for _, c := range privScriptPaths {
		t.Setenv(c.key, "")
		_ = os.Unsetenv(c.key)
		got, errOut := stderrOf(t, c.resolve)
		if got != c.installed[0] && got != c.installed[1] {
			t.Errorf("%s: %s is not an installed script %v", c.key, got, c.installed)
		}
		if errOut != "" {
			t.Errorf("%s: nothing inherited, yet stderr says %q", c.key, errOut)
		}
	}
}

// The one direct read the scan keeps (privFailsClosed): AMASTAN_PRIV_DRY without the marker refuses.
func TestPrivDryWithoutTheMarkerRefusesTheVerb(t *testing.T) {
	restoreEnvAfterRun(t)
	withMarker(t, false)
	t.Setenv("AMASTAN_PRIV_DRY", "1")
	var code int
	_, errOut := stderrOf(t, func() string { code = run([]string{"runtime-set", "START_POLICY=recommended"}); return "" })
	if code != 2 || !strings.Contains(errOut, "refusing AMASTAN_PRIV_DRY") {
		t.Fatalf("AMASTAN_PRIV_DRY without the marker: code=%d stderr=%q (want a refusal, exit 2)", code, errOut)
	}
}
