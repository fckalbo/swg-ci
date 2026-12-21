//go:build !windows && !linux && !darwin

package ca

// verifyTrusted: no trust-store check exists for this system. A configured CA path was reported
// as trusted ("CA path configured"); nothing checked is not trusted (W7-LINUX R2).
func verifyTrusted(caPath string) (bool, string) {
	_ = caPath
	return false, "not checked: this agent has no trust-store check for this system"
}
