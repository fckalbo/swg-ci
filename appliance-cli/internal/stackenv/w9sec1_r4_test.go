package stackenv

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

// W9-SEC1 R4 (RULING (CTO) W9-SEC1 ROUND 3, P2): the console does not scrub its environment, so the
// docker program it runs and the module list come from it only under the disposable-VM marker.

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

func TestDockerBinaryIgnoresAnInheritedValueWithoutTheMarker(t *testing.T) {
	r4Marker(t, false)
	t.Setenv("AMASTAN_DOCKER_BIN", filepath.Join(t.TempDir(), "docker"))
	var got string
	errOut := r4Stderr(t, func() { got = DockerBinary() })
	if got != "/usr/bin/docker" {
		t.Fatalf("without the marker the environment chose the docker program: %s", got)
	}
	if !strings.Contains(errOut, "AMASTAN_DOCKER_BIN from the environment ignored") {
		t.Fatalf("the ignored value is not named: %q", errOut)
	}
}

func TestDockerBinaryHonoursATestValueWithTheMarker(t *testing.T) {
	r4Marker(t, true)
	test := filepath.Join(t.TempDir(), "docker")
	t.Setenv("AMASTAN_DOCKER_BIN", test)
	if got := DockerBinary(); got != test {
		t.Fatalf("with the marker got %s, want %s", got, test)
	}
}

func TestDockerBinaryIsTheFixedOneWhenNothingIsInherited(t *testing.T) {
	r4Marker(t, false)
	t.Setenv("AMASTAN_DOCKER_BIN", "")
	_ = os.Unsetenv("AMASTAN_DOCKER_BIN")
	var got string
	errOut := r4Stderr(t, func() { got = DockerBinary() })
	if got != "/usr/bin/docker" || errOut != "" {
		t.Fatalf("got %s, stderr %q", got, errOut)
	}
}

func TestTheModuleListComesFromTheEnvironmentOnlyWithTheMarker(t *testing.T) {
	t.Setenv("AMASTAN_COMMUNITY_MODULES", "core,ai_guard")
	r4Marker(t, false)
	if got := CommunityModulesFromTestEnv(); got != "" {
		t.Fatalf("without the marker the environment chose the module list: %q", got)
	}
	r4Marker(t, true)
	if got := CommunityModulesFromTestEnv(); got != "core,ai_guard" {
		t.Fatalf("with the marker got %q", got)
	}
}
