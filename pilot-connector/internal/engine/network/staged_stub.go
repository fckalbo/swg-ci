//go:build !windows

package network

// ReadStagedPACFile is Windows-only.
func ReadStagedPACFile() (string, bool) { return "", false }

// ReadObservedProxyServer is Windows-only.
func ReadObservedProxyServer() string { return "" }

// ApplyProxyForCurrentUser validates the IPC payload; registry writes are Windows-only.
func ApplyProxyForCurrentUser(mode, pacPath, directGateway, bypass string) error {
	_, err := PlanProxyForCurrentUser(mode, pacPath, directGateway, bypass)
	return err
}
