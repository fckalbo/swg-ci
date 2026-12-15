package ca

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"strings"
)

// Appliance / interception CA common names (W4-CA). Agents accept the legacy Pilot
// CN during upgrade and the Amastan names after rename/split.
const (
	ApplianceCACN    = "Amastan Appliance CA"
	InterceptionCACN = "Amastan Interception CA"
	LegacyPilotCACN  = "AI-SWG Pilot CA"
)

// TrustedCANicknames are substrings / exact CNs accepted by verifyTrustedName fallbacks
// during the dual-CA transition (Pilot upgrade path + Amastan Appliance / Interception).
func TrustedCANicknames() []string {
	return []string{
		LegacyPilotCACN,
		"AI-SWG",
		"SWG Pilot",
		ApplianceCACN,
		"Amastan Appliance",
		InterceptionCACN,
		"Amastan Interception",
	}
}

// NameLooksLikeApplianceCA reports whether a certutil/security subject listing
// matches a CA we install (Pilot during upgrade, Amastan after rename).
func NameLooksLikeApplianceCA(subjectOrListing string) bool {
	s := subjectOrListing
	for _, n := range TrustedCANicknames() {
		if n != "" && strings.Contains(s, n) {
			return true
		}
	}
	return false
}

// NSSNicknameForCA picks a certutil nickname for NSS imports from the certificate CN
// so Pilot / Appliance / Interception coexist as three distinct nicknames in one NSS DB.
// Windows trust-store paths do not use this helper.
func NSSNicknameForCA(caPath string) string {
	raw, err := os.ReadFile(caPath)
	if err != nil {
		return ApplianceCACN
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return ApplianceCACN
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ApplianceCACN
	}
	cn := strings.TrimSpace(cert.Subject.CommonName)
	switch cn {
	case LegacyPilotCACN, ApplianceCACN, InterceptionCACN:
		return cn
	}
	if cn != "" {
		return cn
	}
	return ApplianceCACN
}
