//go:build lab

package transport

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
)

func TestInsecureSkipVerifyRequestedLab(t *testing.T) {
	t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "1")
	AppliancePinned = func() bool { return true }
	t.Cleanup(func() { AppliancePinned = nil; t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "") })
	if InsecureSkipVerifyRequested() {
		t.Fatal("pinned lab agent must not honor skip verify")
	}
	AppliancePinned = func() bool { return false }
	if !InsecureSkipVerifyRequested() {
		t.Fatal("unpinned lab agent may skip verify")
	}
}

// Lab builds only: an unpinned agent with PILOT_INSECURE_SKIP_VERIFY=1 skips verification, with or
// without a CA file (the behaviour every build had before F-128).
func TestControlPlaneClientInsecureSkipLab(t *testing.T) {
	ca := pintest.NewCA(t, "Some CA")
	path := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(path, ca.PEM, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "1")
	for _, p := range []string{path, ""} {
		c, anchor, err := NewControlPlaneHTTPClient(p, 0)
		if err != nil || anchor != AnchorNone || !tlsInsecureSkip(c) {
			t.Fatalf("skip-verify (CA file %q): anchor=%v skip=%v err=%v", p, anchor, tlsInsecureSkip(c), err)
		}
	}
}
