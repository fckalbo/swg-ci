package stackenv

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// GoblinProductionDir is root-owned Goblin secrets on a production appliance.
const GoblinProductionDir = "/etc/amastan/goblin"

// GoblinHostPathsForCompose returns compose interpolation keys for a rendered Goblin dir.
func GoblinHostPathsForCompose(dir string) SecretVars {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return nil
	}
	return SecretVars{
		"GOBLIN_ENV_FILE":      filepath.Join(dir, "appliance.env"),
		"GOBLIN_TLS_CERT_HOST": filepath.Join(dir, "tls.crt"),
		"GOBLIN_TLS_KEY_HOST":  filepath.Join(dir, "tls.key"),
		// Appliance CA copy written by stack-prepare (prep_goblin_tls, gap D2):
		// goblin-control verifies its proxy's CA-signed certificate against it.
		"GOBLIN_TLS_CA_HOST":            filepath.Join(dir, "ca.crt"),
		"GOBLIN_TURN_SECRET_FILE_HOST":  filepath.Join(dir, "turn.secret"),
		"GOBLIN_FIREWALL_HOST_DIR_HOST": filepath.Join(dir, "fw"),
		"GOBLIN_INSTANCE_ID":            "goblin-appliance-01",
	}
}

// goblinComposeRenderKeys are the non-secret keys from the rendered appliance.env
// that the Community compose files interpolate (network layout, uids/gids, ports).
// Secrets (operator token, hop token, owner key, TURN secret) stay in appliance.env
// only: the project .env is an env_file for many services and must not carry them.
var goblinComposeRenderKeys = []string{
	"GOBLIN_INSTANCE_ID",
	"GOBLIN_DOCKER_GID",
	"GOBLIN_PROXY_UID",
	"GOBLIN_PROXY_GID",
	"GOBLIN_PUBLIC_PORT",
	"GOBLIN_SESSION_NETWORK",
	"GOBLIN_SESSION_BRIDGE",
	"GOBLIN_SESSION_SUBNET",
	"GOBLIN_SESSION_IP_RANGE",
	"GOBLIN_PROXY_IP",
	"GOBLIN_CONTROL_SESSIONS_IP",
	"GOBLIN_HOP_NETWORK",
	"GOBLIN_HOP_SUBNET",
	"GOBLIN_HOP_CONTROL_IP",
	"GOBLIN_HOP_PROXY_IP",
	"GOBLIN_TURN_PORT",
	"GOBLIN_TURN_RELAY_PORT_MIN",
	"GOBLIN_TURN_RELAY_PORT_MAX",
	"GOBLIN_TLS_CERT_HOST",
	"GOBLIN_TLS_KEY_HOST",
	"GOBLIN_TURN_SECRET_FILE_HOST",
	"GOBLIN_FIREWALL_HOST_DIR_HOST",
}

// MergeGoblinHostPathsIntoDotenv merges the rendered Goblin settings into the
// project .env after goblin-render-env. It keeps every existing .env entry,
// sets the compose host paths and the non-secret render keys (the render is the
// source of truth for those), points the sidecar at the container hop paths, and
// syncs the sidecar RBI pool cap with the RAM-derived Goblin seat count.
func MergeGoblinHostPathsIntoDotenv(dotenvPath, goblinDir string) error {
	paths := GoblinHostPathsForCompose(goblinDir)
	if paths == nil {
		return fmt.Errorf("goblin: empty dir")
	}
	applianceEnv := paths["GOBLIN_ENV_FILE"]
	if _, err := os.Stat(applianceEnv); err != nil {
		return fmt.Errorf("goblin: missing %s: %w", applianceEnv, err)
	}
	rendered, err := ParseDotenv(applianceEnv)
	if err != nil {
		return fmt.Errorf("goblin: read %s: %w", applianceEnv, err)
	}
	onDisk, err := ParseDotenv(dotenvPath)
	if err != nil {
		return fmt.Errorf("goblin: read %s: %w", dotenvPath, err)
	}
	merged := SecretVars{}
	for k, v := range onDisk {
		merged[k] = v
	}
	for k, v := range paths {
		merged[k] = v
	}
	for _, k := range goblinComposeRenderKeys {
		if v := strings.TrimSpace(rendered[k]); v != "" {
			merged[k] = v
		}
	}
	// Container paths: the sidecar reads the hop secrets from its /config/goblin mount.
	merged["GOBLIN_HOP_TOKEN_FILE"] = "/config/goblin/hop-token"
	merged["GOBLIN_HOP_CA_FILE"] = "/config/goblin/hop-ca.crt"
	if strings.TrimSpace(merged["GOBLIN_HOP_URL"]) == "" {
		merged["GOBLIN_HOP_URL"] = "https://goblin-control:8443"
	}
	capVars := SecretVars{
		"GOBLIN_MAX_SESSIONS":         rendered["GOBLIN_MAX_SESSIONS"],
		"GOBLIN_LICENCE_MAX_SESSIONS": onDisk["GOBLIN_LICENCE_MAX_SESSIONS"],
		"RBI_MAX_SESSIONS":            onDisk["RBI_MAX_SESSIONS"],
	}
	seats := effectiveGoblinSeatCap(capVars)
	if seats < 1 {
		return fmt.Errorf("goblin: host RAM cannot support RBI sessions (GOBLIN_MAX_SESSIONS=%q); community needs ~37 GiB for 10 seats or disable mod-rbi",
			strings.TrimSpace(rendered["GOBLIN_MAX_SESSIONS"]))
	}
	merged["GOBLIN_LICENCE_MAX_SESSIONS"] = strconv.Itoa(seats)
	merged["RBI_MAX_SESSIONS"] = strconv.Itoa(seats)
	if err := WriteStagingDotenv(dotenvPath, merged); err != nil {
		return err
	}
	return os.Chmod(dotenvPath, 0o600)
}

// PublishGoblinHopSecrets copies the hop token and CA from the root-only render
// dir into <installRoot>/config/goblin, the directory the sidecar mounts.
func PublishGoblinHopSecrets(goblinDir, installRoot string) error {
	dest := GoblinConfigDir(installRoot)
	if err := os.MkdirAll(dest, 0o700); err != nil {
		return err
	}
	for _, f := range []struct {
		name string
		mode os.FileMode
	}{{"hop-token", 0o600}, {"hop-ca.crt", 0o644}} {
		b, err := os.ReadFile(filepath.Join(goblinDir, f.name))
		if err != nil {
			return fmt.Errorf("goblin: %w", err)
		}
		out := filepath.Join(dest, f.name)
		if err := os.WriteFile(out, b, f.mode); err != nil {
			return err
		}
		if err := os.Chmod(out, f.mode); err != nil {
			return err
		}
	}
	return nil
}
