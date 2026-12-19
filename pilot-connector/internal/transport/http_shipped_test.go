//go:build !lab

package transport

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
)

func TestNewHTTPClientIgnoresInsecureSkipWhenUnpinnedShipped(t *testing.T) {
	// F-128: shipped build ignores the env even when unpinned.
	t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "1")
	AppliancePinned = func() bool { return false }
	t.Cleanup(func() { AppliancePinned = nil; t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "") })
	c, err := NewHTTPClient("", 0)
	if err != nil {
		t.Fatal(err)
	}
	if tlsInsecureSkip(c) {
		t.Fatal("shipped build must not set InsecureSkipVerify")
	}
}

// F-128: an unpinned shipped agent ignores PILOT_INSECURE_SKIP_VERIFY on the control-plane client:
// the anchors stay the CA file or the system roots.
func TestControlPlaneClientIgnoresInsecureSkipShipped(t *testing.T) {
	ca := pintest.NewCA(t, "Some CA")
	path := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(path, ca.PEM, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "1")
	c, anchor, err := NewControlPlaneHTTPClient(path, 0)
	if err != nil || anchor != AnchorCAFile || tlsInsecureSkip(c) {
		t.Fatalf("with CA file: anchor=%v skip=%v err=%v", anchor, tlsInsecureSkip(c), err)
	}
	c, anchor, err = NewControlPlaneHTTPClient("", 0)
	if err != nil || anchor != AnchorNone || tlsInsecureSkip(c) {
		t.Fatalf("without CA file: anchor=%v skip=%v err=%v", anchor, tlsInsecureSkip(c), err)
	}
}
