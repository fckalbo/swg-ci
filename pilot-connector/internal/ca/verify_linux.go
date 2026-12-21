//go:build linux

package ca

import (
	"strings"
)

// verifyTrusted reports whether this exact certificate (its DER bytes) is trusted by every target
// the Linux agent puts CAs in (W7-LINUX L3): the system trust store, the policy of every installed
// Firefox (deb and snap), and the Chrome-family NSS databases of every signed-in desktop user (from
// the session helper's report). One target that does not hold it, or cannot be checked, is not ok:
// ca_ok is true only when every target verifies. It said ok when the file merely existed, or when a
// per-user copy existed that nothing on the system reads (W7-LINUX P1a, gap P02).
// The Amastan Appliance CA and the legacy Pilot CA are accepted alike during the dual-CA
// transition: the check is by the certificate's bytes, never by its name.
func verifyTrusted(caPath string) (bool, string) {
	if strings.TrimSpace(caPath) == "" {
		return false, "no CA file recorded"
	}
	c, err := readCertFile(caPath)
	if err != nil {
		if exists(caPath) {
			return false, "CA file is not a certificate: " + caPath
		}
		return false, "CA file unreadable: " + err.Error()
	}
	ok, sys := systemHolds(c.Raw)
	if !ok {
		return false, sys
	}
	parts := []string{sys}
	ok, ff := firefoxHolds(c.Raw)
	if !ok {
		return false, ff
	}
	if ff != "" {
		parts = append(parts, ff)
	}
	ok, nss := nssHolds(sha256Hex(c.Raw))
	if !ok {
		return false, nss
	}
	parts = append(parts, nss)
	return true, strings.Join(parts, "; ")
}
