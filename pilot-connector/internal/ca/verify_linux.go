//go:build linux

package ca

import (
	"os"
	"os/exec"
	"path/filepath"
)

func verifyTrusted(caPath string) (bool, string) {
	home, _ := os.UserHomeDir()
	userCopy := filepath.Join(home, ".local", "share", "ca-certificates", "ai-swg-pilot-ca.crt")
	if caPath != "" {
		if _, err := os.Stat(caPath); err == nil {
			return true, "CA file present at " + caPath
		}
	}
	if _, err := os.Stat(userCopy); err == nil {
		return true, "user CA copy installed"
	}
	if _, err := exec.LookPath("certutil"); err == nil {
		nss := filepath.Join(home, ".pki", "nssdb")
		if _, err := os.Stat(nss); err == nil {
			out, _ := exec.Command("certutil", "-d", "sql:"+nss, "-L").CombinedOutput()
			// W4-CA: Amastan Appliance CA / Interception + legacy Pilot nicknames.
			if NameLooksLikeApplianceCA(string(out)) {
				return true, "NSS DB (Firefox)"
			}
		}
	}
	return false, "not found — run: pilot-connect install-ca"
}
