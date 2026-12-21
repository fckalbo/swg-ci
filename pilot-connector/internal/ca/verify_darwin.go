//go:build darwin

package ca

// verifyTrusted: the macOS agent does not read the keychain yet (W7-LINUX R2). It said "trusted"
// when `security find-certificate` printed anything for the CA file, or when any certificate in a
// keychain carried the name of the Amastan Appliance CA, the interception CA or the legacy Pilot
// CA, whoever issued it and whatever its trust settings. Nothing checked is not trusted.
func verifyTrusted(caPath string) (bool, string) {
	_ = caPath
	return false, "not checked: the macOS agent does not read the keychain yet"
}
