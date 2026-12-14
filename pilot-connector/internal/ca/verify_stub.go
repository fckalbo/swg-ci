//go:build !windows && !linux && !darwin

package ca

func verifyTrusted(caPath string) (bool, string) {
	if caPath != "" {
		return true, "CA path configured"
	}
	return false, "unknown platform"
}
