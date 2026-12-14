package pac

import "strings"

// RefuseDefaultPACFile is true when fetch-pac would recreate the leftover
// stateDir/proxy.pac while desired proxy_mode is direct.
func RefuseDefaultPACFile(out, defaultOut, proxyMode string) bool {
	if out != defaultOut {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(proxyMode), "direct")
}
