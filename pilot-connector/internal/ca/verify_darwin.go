//go:build darwin

package ca

import (
	"os"
	"os/exec"
	"strings"
)

func verifyTrusted(caPath string) (bool, string) {
	if caPath != "" {
		if _, err := os.Stat(caPath); err == nil {
			out, _ := exec.Command("security", "find-certificate", "-a", "-p", caPath).CombinedOutput()
			if len(out) > 0 && strings.Contains(string(out), "BEGIN CERTIFICATE") {
				return true, "keychain trust"
			}
		}
	}
	// W4-CA: accept Amastan Appliance CA and Amastan Interception CA, plus legacy Pilot.
	for _, nick := range []string{ApplianceCACN, LegacyPilotCACN, InterceptionCACN} {
		out, _ := exec.Command("security", "find-certificate", "-a", "-c", nick).CombinedOutput()
		if len(out) > 0 {
			return true, "login keychain"
		}
	}
	return false, "not found — run: pilot-connect install-ca"
}
