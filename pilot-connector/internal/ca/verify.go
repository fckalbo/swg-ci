package ca

// VerifyTrusted reports whether the pilot CA appears to be installed locally.
func VerifyTrusted(caPath string) (bool, string) {
	return verifyTrusted(caPath)
}
