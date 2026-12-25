package diskencrypt

import (
	"os"
	"path/filepath"
	"strings"
)

// DefaultPCRs is the Clevis bind set for existing boxes and upgrades (Wave 2 Q10 /
// W4-CA): PCR 7 only. An upgrade must never leave a box that cannot unlock.
var DefaultPCRs = []string{"7"}

// ExtraPCRsRelPath is the production opt-in file under the install root
// (/etc/amastan/tpm-extra-pcrs): one line of comma-separated PCR numbers.
const ExtraPCRsRelPath = "etc/amastan/tpm-extra-pcrs"

// ResolvePCRs returns the PCR list for a new TPM bind. Extra PCRs are opt-in via
// /etc/amastan/tpm-extra-pcrs, or AMASTAN_TPM_EXTRA_PCRS in disposable-VM tests.
// Empty/unset keeps DefaultPCRs.
func ResolvePCRs() []string {
	return ResolvePCRsRoot("")
}

// ResolvePCRsRoot is ResolvePCRs under an optional root (tests / FAKE_ROOT).
func ResolvePCRsRoot(root string) []string {
	extra := ""
	conf := ExtraPCRsRelPath
	if root != "" {
		conf = filepath.Join(root, ExtraPCRsRelPath)
	} else {
		conf = "/" + ExtraPCRsRelPath
	}
	if raw, err := os.ReadFile(conf); err == nil {
		extra = strings.TrimSpace(string(raw))
		extra = strings.Map(func(r rune) rune {
			if r == ' ' || r == '\n' || r == '\r' || r == '\t' {
				return -1
			}
			return r
		}, extra)
	}
	if v := strings.TrimSpace(TestEnvValue("AMASTAN_TPM_EXTRA_PCRS")); v != "" { // W9-SEC1 R4: marker only
		extra = v
	}
	if extra == "" {
		out := make([]string, len(DefaultPCRs))
		copy(out, DefaultPCRs)
		return out
	}
	seen := map[string]bool{"7": true}
	out := []string{"7"}
	for _, part := range strings.Split(extra, ",") {
		p := strings.TrimSpace(part)
		if p == "" || p == "7" || seen[p] {
			continue
		}
		ok := true
		for _, r := range p {
			if r < '0' || r > '9' {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}

// ClevisPCRIDs is the comma-joined form Clevis expects in pcr_ids.
func ClevisPCRIDs(pcrs []string) string {
	if len(pcrs) == 0 {
		return strings.Join(DefaultPCRs, ",")
	}
	return strings.Join(pcrs, ",")
}
