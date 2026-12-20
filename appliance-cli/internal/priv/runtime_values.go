package priv

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/datadisk"
)

var ipv4RuntimeRe = regexp.MustCompile(`^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$`)

// ValidateRuntimeValue checks allowlisted values per runtime key.
var moduleListRe = regexp.MustCompile(`^(none|[a-z0-9_-]{1,32}(,[a-z0-9_-]{1,32}){0,31})$`)

// envoyAcceptCIDRRe is one entry of AMASTAN_ENVOY_ACCEPT_ATTACHED_SUBNETS, as scripts/runtime/envoy-entrypoint.sh
// reads it: dotted decimal without leading zeros, prefix 1-32 (octets <= 255 and host bits are checked after).
var envoyAcceptCIDRRe = regexp.MustCompile(`^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})/([1-9]|[12][0-9]|3[0-2])$`)

// EnvoyAcceptAttachedSubnetsKey is the runtime key Amastan support sets with the break-glass action
// envoy-accept-subnets (internal/support), through runtime-set (W6R-ENVOY-REACH).
const EnvoyAcceptAttachedSubnetsKey = "AMASTAN_ENVOY_ACCEPT_ATTACHED_SUBNETS"

// The accept list's bounds, the same numbers as scripts/runtime/envoy-entrypoint.sh (ACCEPT_MAX_SUBNETS,
// ACCEPT_MAX_LENGTH) and the shared table's "bounds". 16 subnets of the longest form take 303 characters.
const (
	EnvoyAcceptMaxSubnets = 16
	EnvoyAcceptMaxLength  = 320
)

// validateEnvoyAcceptSubnets is the Envoy entrypoint's grammar in canonical form (W6R): empty (clears), or
// at most EnvoyAcceptMaxSubnets comma-separated IPv4 CIDRs (at most EnvoyAcceptMaxLength characters) with no
// blanks, no empty entry, no leading zero, prefix 1-32 and no host bits. The entrypoint also trims blanks
// around entries; runtime-set stores only the canonical form, so it never writes a value the entrypoint
// refuses (shared table: tests/scripts/fixtures/w6r_envoy_accept_values.json).
func validateEnvoyAcceptSubnets(value string) error {
	const key = EnvoyAcceptAttachedSubnetsKey
	if value == "" {
		return nil
	}
	if len(value) > EnvoyAcceptMaxLength {
		return fmt.Errorf("priv: %s: %d characters; at most %d characters are allowed", key, len(value), EnvoyAcceptMaxLength)
	}
	items := strings.Split(value, ",")
	if len(items) > EnvoyAcceptMaxSubnets {
		return fmt.Errorf("priv: %s: %d subnets; at most %d subnets are allowed", key, len(items), EnvoyAcceptMaxSubnets)
	}
	for _, item := range items {
		m := envoyAcceptCIDRRe.FindStringSubmatch(item)
		bad := m == nil
		var addr uint32
		if !bad {
			for _, o := range m[1:5] {
				n, err := strconv.Atoi(o)
				if err != nil || n > 255 {
					bad = true
					break
				}
				addr = addr<<8 | uint32(n)
			}
		}
		if bad {
			return fmt.Errorf("priv: %s: %q is not an IPv4 subnet in CIDR form (like 192.168.16.0/20; comma-separated, no blanks, no empty entry, no leading zeros, prefix 1-32)", key, item)
		}
		plen, _ := strconv.Atoi(m[5])
		mask := ^uint32(0) << (32 - plen)
		if addr&^mask != 0 {
			n := addr & mask
			return fmt.Errorf("priv: %s: %s has host bits set (the network is %d.%d.%d.%d/%d)", key, item,
				n>>24, n>>16&255, n>>8&255, n&255, plen)
		}
	}
	return nil
}

func ValidateRuntimeValue(key, value string) error {
	v := strings.TrimSpace(value)
	switch key {
	case "FAIL_MODE":
		switch v {
		case "open", "closed", "monitor_7d":
			return nil
		default:
			return fmt.Errorf("priv: FAIL_MODE must be open, closed, or monitor_7d")
		}
	case "START_POLICY":
		switch v {
		case "monitor_7d", "recommended", "strict":
			return nil
		default:
			return fmt.Errorf("priv: START_POLICY must be monitor_7d, recommended, or strict")
		}
	case "ADMIN_UI_SCHEME":
		switch v {
		case "http", "https":
			return nil
		default:
			return fmt.Errorf("priv: ADMIN_UI_SCHEME must be http or https")
		}
	case "CERT_INSPECTION":
		switch v {
		case "generate", "import", "skip":
			return nil
		default:
			return fmt.Errorf("priv: CERT_INSPECTION must be generate, import, or skip")
		}
	case "SWG_ADMIN_FQDN":
		if len(v) == 0 || len(v) > 253 {
			return fmt.Errorf("priv: SWG_ADMIN_FQDN length")
		}
		return nil
	case "SWG_DATA_DISK":
		if v == "none" {
			return nil
		}
		if err := datadisk.ValidateShape(v); err != nil {
			return fmt.Errorf("priv: SWG_DATA_DISK must be none or a confined whole-disk path: %w", err)
		}
		return nil
	case "SWG_DATA_ROOT":
		if v == "/var/lib/amastan" || strings.HasPrefix(v, "/var/lib/amastan/") && !strings.Contains(v, "..") {
			return nil
		}
		return fmt.Errorf("priv: SWG_DATA_ROOT must be under /var/lib/amastan")
	case "SWG_MGMT_IP", "SWG_DATA_IP":
		if !ipv4RuntimeRe.MatchString(v) || v == "0.0.0.0" || strings.HasPrefix(v, "127.") {
			return fmt.Errorf("priv: plane IP must be a non-loopback IPv4")
		}
		return nil
	case "SWG_COMPOSE_CMD":
		if len(v) < 12 || len(v) > 4096 || !strings.HasPrefix(v, "docker compose ") {
			return fmt.Errorf("priv: SWG_COMPOSE_CMD must start with docker compose")
		}
		return nil
	case "SWG_LICENSE_KEY_FILE":
		if !strings.HasPrefix(v, "/etc/amastan/") {
			return fmt.Errorf("priv: SWG_LICENSE_KEY_FILE path")
		}
		return nil
	case "ENVIRONMENT":
		if v != "production" {
			return fmt.Errorf("priv: ENVIRONMENT must be production on apply")
		}
		return nil
	case "SWG_LAYOUT":
		switch v {
		case "lite", "standard", "ha":
			return nil
		default:
			return fmt.Errorf("priv: SWG_LAYOUT")
		}
	case "AMASTAN_COMMUNITY_MODULES", "SWG_MODULES_ENABLED":
		if !moduleListRe.MatchString(v) {
			return fmt.Errorf("priv: %s must be none or a comma list of module ids", key)
		}
		return nil
	case "SWG_SSO_ENABLED":
		switch v {
		case "0", "1":
			return nil
		default:
			return fmt.Errorf("priv: SWG_SSO_ENABLED must be 0 or 1")
		}
	case "SWG_ML_DISABLED":
		// Exact values only (no trim): 1 = AI off; empty or 0 = AI on / clear stale off.
		switch value {
		case "0", "1", "":
			return nil
		default:
			return fmt.Errorf("priv: SWG_ML_DISABLED must be 0, 1, or empty")
		}
	case "GOBLIN_LICENCE_MAX_SESSIONS":
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 10 {
			return fmt.Errorf("priv: Community Goblin cap is 10")
		}
		return nil
	case "PILOT_HTTP_STRICT":
		switch v {
		case "0", "1":
			return nil
		default:
			return fmt.Errorf("priv: PILOT_HTTP_STRICT must be 0 or 1")
		}
	case "AMASTAN_ENVOY_ACCEPT_ATTACHED_SUBNETS":
		// W6R: exact value (no trim); empty clears the accepted list.
		return validateEnvoyAcceptSubnets(value)
	case "PILOT_HTTP_VALVE_DEVICES":
		// Comma-separated device ids (or a single id); length bound only.
		if len(v) > 4096 {
			return fmt.Errorf("priv: PILOT_HTTP_VALVE_DEVICES too long")
		}
		return nil
	default:
		return fmt.Errorf("priv: unknown runtime key %s", key)
	}
}
