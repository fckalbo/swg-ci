package stackenv

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// MergeMissingGeneratedSecrets adds keys that GenerateSecrets would mint when they are
// absent or empty in path. Existing non-empty values are never changed. Owner and mode
// of path are preserved. Returns the names of keys that were added (never their values)
// and operator-facing log lines that name those keys only.
func MergeMissingGeneratedSecrets(path, mgmtIP, dataIP string) (added []string, logLines []string, err error) {
	onDisk, err := ParseDotenv(path)
	if err != nil {
		return nil, nil, err
	}
	before := SecretVars{}
	for k, v := range onDisk {
		before[k] = v
	}
	generated, err := GenerateSecrets(onDisk, mgmtIP, dataIP)
	if err != nil {
		return nil, nil, err
	}
	allow := map[string]struct{}{}
	for _, k := range GeneratedSecretKeys {
		allow[k] = struct{}{}
	}
	merged := SecretVars{}
	for k, v := range before {
		merged[k] = v
	}
	for _, k := range GeneratedSecretKeys {
		old := strings.TrimSpace(before[k])
		if old != "" {
			continue
		}
		neu := strings.TrimSpace(generated[k])
		if neu == "" {
			continue
		}
		if _, ok := allow[k]; !ok {
			continue
		}
		merged[k] = neu
		added = append(added, k)
		logLines = append(logLines, fmt.Sprintf("added missing generated secret %s", k))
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
	tmp, err := os.CreateTemp(dir, ".env.merge-missing.*")
	if err != nil {
		return nil, nil, err
	}
	tmpName := tmp.Name()
	defer func() {
		_ = os.Remove(tmpName)
	}()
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
			// Non-root tests cannot chown to another uid; keep going when same-user.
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
