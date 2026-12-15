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
	case "RETENTION_DAYS":
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 3650 {
			return fmt.Errorf("priv: RETENTION_DAYS must be 1–3650")
		}
		return nil
	case "RETENTION_DISK_PERCENT":
		n, err := strconv.Atoi(v)
		if err != nil || (n != 10 && n != 20 && n != 50 && n != 80) {
			return fmt.Errorf("priv: RETENTION_DISK_PERCENT must be 10, 20, 50 or 80")
		}
		return nil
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
