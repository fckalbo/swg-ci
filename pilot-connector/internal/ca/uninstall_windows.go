//go:build windows

package ca

import "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/hiddenexec"

func uninstallThumbprint(thumb string) error {
	// certutil -delstore <store> <sha1> removes exactly that certificate; non-zero when absent.
	errMachine := hiddenexec.Command("certutil", "-delstore", "Root", thumb).Run()
	errUser := hiddenexec.Command("certutil", "-delstore", "-user", "Root", thumb).Run()
	if errMachine != nil && errUser != nil {
		return errMachine
	}
	return nil
}
