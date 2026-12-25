package setup

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

// W9-SEC1 R4 (RULING (CTO) W9-SEC1 ROUND 3): the network probe's DNS name and update host are fixed
// (nothing set AMASTAN_PROBE_DNS_NAME or AMASTAN_UPDATE_PROBE_HOST), even under the marker.
func TestTheNetworkProbeTargetsAreFixed(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "disposable-vm-test")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	t.Setenv("AMASTAN_PROBE_DNS_NAME", "test.invalid")
	t.Setenv("AMASTAN_UPDATE_PROBE_HOST", "192.0.2.1")
	if got := probeDNSName(); got != defaultProbeDNSName {
		t.Fatalf("probe DNS name %q, want the fixed %q", got, defaultProbeDNSName)
	}
	if got := updateServerHost(); got != "" {
		t.Fatalf("update probe host %q came from the environment", got)
	}
}
