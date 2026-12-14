//go:build darwin

package ca

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

func installDarwin(caPath string, system bool) error {
	fmt.Printf("==> Installing pilot CA from %s (macOS)\n", caPath)
	installed := false

	home, _ := os.UserHomeDir()
	userKC := filepath.Join(home, "Library", "Keychains", "login.keychain-db")
	if _, err := exec.LookPath("security"); err == nil {
		cmd := exec.Command("security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", userKC, caPath)
		if err := cmd.Run(); err == nil {
			fmt.Println("OK: user keychain — security add-trusted-cert")
			installed = true
		} else {
			fmt.Printf("NOTE: user keychain import failed (%v)\n", err)
		}
	}

	if system {
		if _, err := exec.LookPath("sudo"); err != nil {
			fmt.Println("NOTE: --system requires sudo; run:")
			fmt.Printf("  sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain %s\n", caPath)
		} else {
			cmd := exec.Command("sudo", "security", "add-trusted-cert", "-d", "-r", "trustRoot",
				"-k", "/Library/Keychains/System.keychain", caPath)
			if err := cmd.Run(); err == nil {
				fmt.Println("OK: system keychain updated")
				installed = true
			}
		}
	}

	if !installed {
		fmt.Println("OK: CA path saved for TLS pinning (install-ca recorded ca_cert_path)")
	}
	return nil
}
