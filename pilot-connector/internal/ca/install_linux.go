//go:build linux

package ca

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// InstallLinux copies the pilot CA into common Linux trust stores.
func installLinux(caPath string, system bool) error {
	installed := false
	fmt.Printf("==> Installing pilot CA from %s\n", caPath)

	userCertDir := filepath.Join(os.Getenv("HOME"), ".local", "share", "ca-certificates")
	if err := os.MkdirAll(userCertDir, 0o755); err == nil {
		dest := filepath.Join(userCertDir, "ai-swg-pilot-ca.crt")
		if err := copyFile(caPath, dest); err == nil {
			fmt.Printf("OK: user copy → %s\n", dest)
		}
	}

	if system {
		if _, err := exec.LookPath("sudo"); err != nil {
			fmt.Println("NOTE: --system requires sudo; run:")
			fmt.Printf("  sudo cp %s /usr/local/share/ca-certificates/ai-swg-pilot.crt && sudo update-ca-certificates\n", caPath)
		} else if _, err := exec.LookPath("update-ca-certificates"); err == nil {
			cmd := exec.Command("sudo", "cp", caPath, "/usr/local/share/ca-certificates/ai-swg-pilot.crt")
			if err := cmd.Run(); err == nil {
				if err := exec.Command("sudo", "update-ca-certificates").Run(); err == nil {
					fmt.Println("OK: system trust store updated via update-ca-certificates")
					installed = true
				}
			}
		}
	}

	nssDB := filepath.Join(os.Getenv("HOME"), ".pki", "nssdb")
	if _, err := exec.LookPath("certutil"); err == nil {
		if info, err := os.Stat(nssDB); err == nil && info.IsDir() {
			// W4-CA round 7: NSSNicknameForCA reads the cert CN so "AI-SWG Pilot CA",
			// "Amastan Appliance CA", and "Amastan Interception CA" get distinct nicknames
			// and both roots coexist in NSS. Windows paths unchanged.
			nick := NSSNicknameForCA(caPath)
			cmd := exec.Command("certutil", "-d", "sql:"+nssDB, "-A", "-t", "C,,", "-n", nick, "-i", caPath)
			if err := cmd.Run(); err == nil {
				fmt.Println("OK: NSS DB (Firefox/Chromium) — certutil import")
				installed = true
			}
		} else {
			fmt.Printf("NOTE: NSS DB not found at %s — Firefox may need manual import\n", nssDB)
		}
	}

	if _, err := exec.LookPath("trust"); err == nil {
		cmd := exec.Command("trust", "anchor", caPath)
		if err := cmd.Run(); err == nil {
			fmt.Println("OK: p11-kit trust anchor registered")
			installed = true
		}
	}

	if !installed && !system {
		// User copy alone is enough for curl --cacert workflows; pinning uses PILOT_CA_CERT.
		fmt.Println("OK: CA path saved for TLS pinning (install-ca recorded ca_cert_path)")
		return nil
	}
	if !installed {
		return fmt.Errorf("manual import required — see docsV2/PILOT_CONNECTOR.md")
	}
	return nil
}
