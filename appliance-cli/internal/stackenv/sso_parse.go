package stackenv

import "strings"

// ParseSSOEnabled interprets SWG_SSO_ENABLED: after trimming surrounding whitespace,
// only the exact value "1" is on. Everything else is off.
// unknown is true when the trimmed value is neither "", "0", nor "1" (treated as off;
// callers should warn by key name only).
func ParseSSOEnabled(raw string) (on bool, unknown bool) {
	v := strings.TrimSpace(raw)
	switch v {
	case "1":
		return true, false
	case "", "0":
		return false, false
	default:
		return false, true
	}
}

// SSOEnabledKeyPresent reports whether SWG_SSO_ENABLED appears in a parsed .env map
// (including an empty value). An empty present value is off and must not be minted to 1.
func SSOEnabledKeyPresent(vars SecretVars) bool {
	if vars == nil {
		return false
	}
	_, ok := vars["SWG_SSO_ENABLED"]
	return ok
}
