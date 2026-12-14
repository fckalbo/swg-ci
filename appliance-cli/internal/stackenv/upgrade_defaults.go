package stackenv

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// UpgradeDefaultKeys are non-secret .env keys added once on upgrade when missing.
// Existing values are never changed. SWG_SSO_ENABLED=1 preserves pre-r1.1.0 behaviour
// where Keycloak always ran (W2-L review P1-1).
var UpgradeDefaultKeys = map[string]string{
	"SWG_SSO_ENABLED": "1",
}

// SSOEnabledForNewInstall returns "1" when Setup chose directory/SSO sign-in, else "0".
func SSOEnabledForNewInstall(directorySkipped bool, directoryURL string) string {
	if directorySkipped {
		return "0"
	}
	if strings.TrimSpace(directoryURL) == "" {
		return "0"
	}
	return "1"
}

// EnsureUpgradeDefaults adds missing UpgradeDefaultKeys to path. Returns added key
// names and log lines (names only). Never overwrites a non-empty existing value.
func EnsureUpgradeDefaults(path string) (added []string, logLines []string, err error) {
	onDisk, err := ParseDotenv(path)
	if err != nil {
		return nil, nil, err
	}
	merged := SecretVars{}
	for k, v := range onDisk {
		merged[k] = v
	}
	for k, def := range UpgradeDefaultKeys {
		// SWG_SSO_ENABLED=: present and off — an admin emptied it; never mint 1 over it.
		if k == "SWG_SSO_ENABLED" {
			if _, present := onDisk[k]; present {
				continue
			}
		} else if strings.TrimSpace(merged[k]) != "" {
			continue
		}
		merged[k] = def
		added = append(added, k)
		logLines = append(logLines, fmt.Sprintf("added missing upgrade default %s=%s", k, def))
	}
	if len(added) == 0 {
		return nil, nil, nil
	}

	st, err := os.Stat(path)
	if err != nil {
		return nil, nil, err
	}
	mode := st.Mode().Perm()
	uid, gid := -1, -1
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		uid, gid = int(sys.Uid), int(sys.Gid)
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".env.upgrade-defaults.*")
	if err != nil {
		return nil, nil, err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Close(); err != nil {
		return nil, nil, err
	}
	if err := WriteStagingDotenv(tmpName, merged); err != nil {
		return nil, nil, err
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		return nil, nil, err
	}
	if uid >= 0 && gid >= 0 {
		if err := os.Chown(tmpName, uid, gid); err != nil {
			if !os.IsPermission(err) && uid != os.Getuid() {
				return nil, nil, err
			}
		}
	}
	if err := os.Rename(tmpName, path); err != nil {
		return nil, nil, err
	}
	return added, logLines, nil
}
