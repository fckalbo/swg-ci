package diskencrypt

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// W9-SEC1 R4 (RULING (CTO) W9-SEC1 ROUND 3): AMASTAN_TPM_EXTRA_PCRS is honoured only under the
// disposable-VM marker ("in disposable-VM tests", as ResolvePCRs says); otherwise the opt-in file.

func r4Marker(t *testing.T, valid bool) {
	t.Helper()
	marker := filepath.Join(t.TempDir(), "disposable-vm-test")
	if valid {
		if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	SetDisposableMarkerPathForTest(marker)
	t.Cleanup(ClearDisposableMarkerOverrideForTest)
	if TestOverridesActive() != valid {
		t.Fatalf("marker valid=%v not in effect: the test cannot verify", valid)
	}
}

func r4Stderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	saved := os.Stderr
	os.Stderr = w
	fn()
	os.Stderr = saved
	_ = w.Close()
	b, _ := io.ReadAll(r)
	_ = r.Close()
	return string(b)
}

func TestExtraPCRsFromTheEnvironmentAreIgnoredWithoutTheMarker(t *testing.T) {
	r4Marker(t, false)
	t.Setenv("AMASTAN_TPM_EXTRA_PCRS", "4,9")
	if got := ClevisPCRIDs(ResolvePCRsRoot(t.TempDir())); got != "7" {
		t.Fatalf("without the marker the environment chose the TPM PCRs: %s", got)
	}
}

func TestExtraPCRsFromTheEnvironmentAreHonouredWithTheMarker(t *testing.T) {
	r4Marker(t, true)
	t.Setenv("AMASTAN_TPM_EXTRA_PCRS", "4,9")
	if got := ClevisPCRIDs(ResolvePCRsRoot(t.TempDir())); got != "7,4,9" {
		t.Fatalf("with the marker got %s, want 7,4,9", got)
	}
}

func TestResolveTestPathNamesAnIgnoredEmptyFixedValue(t *testing.T) {
	r4Marker(t, false)
	t.Setenv("AMASTAN_COMMUNITY_MODULES", "core,ai_guard")
	var got string
	errOut := r4Stderr(t, func() { got = ResolveTestPath("AMASTAN_COMMUNITY_MODULES", "", "amastan") })
	if got != "" || !strings.Contains(errOut, "AMASTAN_COMMUNITY_MODULES from the environment ignored") ||
		!strings.Contains(errOut, "using none") {
		t.Fatalf("got %q, stderr %q", got, errOut)
	}
}
