//go:build darwin

package ca

import "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"

// installDarwin: the macOS agent is not supported (the appliance refuses its download, W7-LINUX
// P1a). It ran `security add-trusted-cert` and returned nil even when nothing was imported ("OK: CA
// path saved"), and nothing checked the result. Until a macOS agent is built and proven, it says so
// and changes nothing (W7-LINUX R2).
func installDarwin(caPath string, system bool) error {
	_, _ = caPath, system
	return &pin.Refusal{Code: "ca:unsupported_os", Reason: "the macOS agent does not put a CA in the keychain yet"}
}
