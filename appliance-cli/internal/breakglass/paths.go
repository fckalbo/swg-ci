package breakglass

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/identity"
)

const (
	defaultVendorPub   = "/etc/amastan/breakglass/vendor_breakglass_ed25519.pub"
	defaultApplianceID = identity.Path
	defaultStateDir    = "/var/lib/amastan/breakglass"
	defaultAuditLog    = "/var/log/amastan/breakglass.log"
)

// RuntimeMgmtEnvFile is where D-11 setup / amastan-priv runtime-set records SWG_MGMT_IP.
const RuntimeMgmtEnvFile = "/etc/amastan/runtime.env"

func testEnv(key string) (string, bool) {
	return diskencrypt.ResolveTestEnv(key)
}

// ResolveVendorPubPath returns vendor breakglass public key path.
func ResolveVendorPubPath() string {
	if p, ok := testEnv("AMASTAN_BREAKGLASS_VENDOR_PUB"); ok && p != "" {
		return p
	}
	return defaultVendorPub
}

// ResolveApplianceIDPath returns file holding this box appliance_id (deployment_id).
func ResolveApplianceIDPath() string {
	if p, ok := testEnv("AMASTAN_BREAKGLASS_APPLIANCE_ID_FILE"); ok && p != "" {
		return p
	}
	return defaultApplianceID
}

// ResolveStateDir returns breakglass state directory.
func ResolveStateDir() string {
	if p, ok := testEnv("AMASTAN_BREAKGLASS_STATE_DIR"); ok && p != "" {
		return p
	}
	return defaultStateDir
}

// ResolveAuditLogPath returns append-only audit log path.
func ResolveAuditLogPath() string {
	if p, ok := testEnv("AMASTAN_BREAKGLASS_AUDIT"); ok && p != "" {
		return p
	}
	return defaultAuditLog
}

// ResolveSSHControlLog is used in tests to record systemctl/pkill calls (no root).
func ResolveSSHControlLog() string {
	if p, ok := testEnv("AMASTAN_BREAKGLASS_SSH_CTL"); ok && p != "" {
		return p
	}
	return ""
}

// ResolveJournalStatePath stores last processed journal cursor for ssh login audit lines.
func ResolveJournalStatePath() string {
	return filepath.Join(ResolveStateDir(), "journal.cursor")
}

// ReadLocalApplianceID reads appliance_id from the identity file (trimmed).
func ReadLocalApplianceID() (string, error) {
	if id, ok := testEnv("AMASTAN_BREAKGLASS_APPLIANCE_ID"); ok && id != "" {
		return id, nil
	}
	raw, err := os.ReadFile(ResolveApplianceIDPath())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", ErrApplianceIDNotSet
		}
		return "", err
	}
	id := string(raw)
	for len(id) > 0 && (id[len(id)-1] == '\n' || id[len(id)-1] == '\r' || id[len(id)-1] == ' ') {
		id = id[:len(id)-1]
	}
	id = strings.TrimSpace(id)
	if id == "" {
		return "", ErrApplianceIDNotSet
	}
	return id, nil
}
