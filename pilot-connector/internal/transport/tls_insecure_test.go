//go:build !lab

package transport

import "testing"

// F-128: shipped build (!lab) always ignores PILOT_INSECURE_SKIP_VERIFY.
func TestInsecureSkipVerifyRequestedShippedIgnoresEnv(t *testing.T) {
	t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "1")
	AppliancePinned = func() bool { return false }
	t.Cleanup(func() { AppliancePinned = nil; t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "") })
	if InsecureSkipVerifyRequested() {
		t.Fatal("shipped build must ignore PILOT_INSECURE_SKIP_VERIFY even when unpinned")
	}
	AppliancePinned = func() bool { return true }
	if InsecureSkipVerifyRequested() {
		t.Fatal("shipped build must ignore PILOT_INSECURE_SKIP_VERIFY when pinned")
	}
}
