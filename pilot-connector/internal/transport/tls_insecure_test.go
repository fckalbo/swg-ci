package transport

import "testing"

func TestInsecureSkipVerifyRequested(t *testing.T) {
	t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "1")
	AppliancePinned = func() bool { return true }
	t.Cleanup(func() { AppliancePinned = nil; t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "") })
	if InsecureSkipVerifyRequested() {
		t.Fatal("pinned agent must not honor skip verify")
	}
	AppliancePinned = func() bool { return false }
	if !InsecureSkipVerifyRequested() {
		t.Fatal("unpinned lab agent may skip verify")
	}
}
