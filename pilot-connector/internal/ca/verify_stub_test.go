//go:build !windows && !linux && !darwin

package ca

import "testing"

// W7-LINUX R2: on a system the agent has no trust-store check for, a configured CA path is not a
// trusted CA. VerifyTrusted said yes ("CA path configured"). Runs here under GOOS=js (node).
func TestOtherOSVerifyDoesNotSayTrusted(t *testing.T) {
	ca := writeTestCA(t, t.TempDir(), ApplianceCACN)
	if ok, detail := VerifyTrusted(ca); ok {
		t.Fatalf("nothing was checked: must not say trusted, got %q", detail)
	}
}
