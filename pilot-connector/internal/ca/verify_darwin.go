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
	out, _ := exec.Command("security", "find-certificate", "-a", "-c", "AI-SWG Pilot CA").CombinedOutput()
	if len(out) > 0 {
		return true, "login keychain"
	}
	return false, "not found — run: pilot-connect install-ca"
}
