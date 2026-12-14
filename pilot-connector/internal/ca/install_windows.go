//go:build windows

package ca

import (
	"fmt"
	"os/exec"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/hiddenexec"
)

func installWindows(caPath string, system bool) error {
	fmt.Printf("==> Installing pilot CA from %s (Windows)\n", caPath)
	installed := false

	if _, err := exec.LookPath("certutil"); err == nil {
		// Prefer Local Machine Root when elevated (service / installer path).
		if system {
			cmd := hiddenexec.Command("certutil", "-addstore", "Root", caPath)
			if err := cmd.Run(); err == nil {
				fmt.Println("OK: machine Root store — certutil -addstore Root (elevated)")
				installed = true
			} else {
				fmt.Printf("NOTE: machine store import failed (%v); falling back to user Root\n", err)
			}
		}
		if !installed {
			cmd := hiddenexec.Command("certutil", "-addstore", "-user", "Root", caPath)
			if err := cmd.Run(); err == nil {
				fmt.Println("OK: user Root store — certutil -addstore -user Root")
				installed = true
			} else {
				fmt.Printf("NOTE: user certutil import failed (%v)\n", err)
				if system {
					fmt.Println("NOTE: machine store requires elevated PowerShell:")
					fmt.Printf("  certutil -addstore Root %s\n", caPath)
				}
			}
		}
	} else {
		return fmt.Errorf("certutil not found — install Windows certificate tools")
	}

	if !installed {
		return fmt.Errorf("certutil import failed — see docsV2/PILOT_CONNECTOR.md")
	}
	return nil
}
