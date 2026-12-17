package priv

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

// LiveRoot is filesystem root for privileged mutations (test override only).
func LiveRoot() string {
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_PRIV_LIVE_ROOT"); ok && strings.TrimSpace(p) != "" {
		return filepath.Clean(p)
	}
	return "/"
}

// ApplyStateDir holds staging files for apply (netplan body, probe targets).
func ApplyStateDir() string {
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_APPLY_STATEDIR"); ok && strings.TrimSpace(p) != "" {
		return filepath.Clean(p)
	}
	return "/run/amastan"
}

// RuntimeEnvPath is the persisted runtime flags file.
func RuntimeEnvPath() string {
	return filepath.Join(LiveRoot(), "etc/amastan/runtime.env")
}

// NetplanDesiredPath is written by setup before netplan-write.
func NetplanDesiredPath() string {
	return filepath.Join(ApplyStateDir(), "netplan-desired.yaml")
}

// ProbeMgmtPath holds management IPv4 for lockout checks.
func ProbeMgmtPath() string {
	return filepath.Join(ApplyStateDir(), "probe-mgmt")
}

// ProbeGatewayPath holds default-route gateway IPv4 for try-window probes.
func ProbeGatewayPath() string {
	return filepath.Join(ApplyStateDir(), "probe-gateway")
}

// ProbeNICPath holds the management interface name for probes.
func ProbeNICPath() string {
	return filepath.Join(ApplyStateDir(), "probe-nic")
}

// ProbeDNSPath holds a fallback DNS resolver for gateway reachability checks.
func ProbeDNSPath() string {
	return filepath.Join(ApplyStateDir(), "probe-dns")
}

// SnapshotDir stores rollback copies during apply.
func SnapshotDir() string {
	return filepath.Join(LiveRoot(), "var/lib/amastan/apply-snapshot")
}

// UpdateIntentLock is the flock(2) file an update holds shared from its first step to its end
// (update.Apply, `amastan update apply`) and amastan-agent takes exclusively, without waiting,
// while it removes update files: an update reading its upload/incoming slot before it holds the
// update lock never loses it. In /run (tmpfs), so a refused update still writes nothing under
// /var/lib/amastan/update.
const UpdateIntentLock = "/run/amastan/update-intent.lock"

// PathInRoot joins path under LiveRoot.
func PathInRoot(p string) string {
	if LiveRoot() == "/" {
		return p
	}
	return filepath.Join(LiveRoot(), strings.TrimPrefix(p, "/"))
}

// MkdirAllRoot creates dirs under LiveRoot.
func MkdirAllRoot(rel string, mode os.FileMode) error {
	return os.MkdirAll(PathInRoot(rel), mode)
}
