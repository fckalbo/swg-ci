//go:build windows

package ca

import "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/hiddenexec"

func removeKnownLabTestRootsWindows() error {
	// certutil -delstore <store> <name|sha1> is a no-op (non-zero) when absent.
	// Only the known leftover CN / thumbprints are passed — never a store dump.
	_ = hiddenexec.Command("certutil", "-delstore", "Root", LabTestRootCN).Run()
	_ = hiddenexec.Command("certutil", "-delstore", "-user", "Root", LabTestRootCN).Run()
	for thumb := range knownLabTestRootSHA1 {
		_ = hiddenexec.Command("certutil", "-delstore", "Root", thumb).Run()
		_ = hiddenexec.Command("certutil", "-delstore", "-user", "Root", thumb).Run()
	}
	return nil
}
