package stackenv

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// SSOEnabledKey is the host switch for the sso compose profile (Keycloak and its database).
const SSOEnabledKey = "SWG_SSO_ENABLED"

// RewriteDotenvAtomic replaces the stack .env at path with vars. The new content goes to a
// temporary file in the same directory, with the mode and owner of the file it replaces, and
// is renamed over it: a reader never sees a half-written file, and a failure at any point (a
// value that cannot be encoded, a full disk) leaves the old file as it was.
// The file must exist: this never creates a stack .env.
func RewriteDotenvAtomic(path string, vars SecretVars) error {
	st, err := os.Stat(path)
	if err != nil {
		return err
	}
	mode := st.Mode().Perm()
	uid, gid := -1, -1
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		uid, gid = int(sys.Uid), int(sys.Gid)
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".env.rewrite.*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := WriteStagingDotenv(tmpName, vars); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, mode); err != nil {
		return err
	}
	if uid >= 0 && gid >= 0 {
		if err := os.Chown(tmpName, uid, gid); err != nil {
			// A normal user cannot give a file away; fine when it is its own file already.
			if !os.IsPermission(err) && uid != os.Getuid() {
				return err
			}
		}
	}
	if f, err := os.Open(tmpName); err == nil {
		_ = f.Sync()
		_ = f.Close()
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// SetSSOEnabledInDotenv sets SWG_SSO_ENABLED in the stack .env, for the value runtime-set has
// just written to runtime.env: compose interpolation and the sidecars read it from the .env.
// Same file and same backup as InstallDotenv.
func SetSSOEnabledInDotenv(value string) error {
	return SetSSOEnabledInDotenvAt(InstallRoot(), DotEnvPath(), value)
}

// SetSSOEnabledInDotenvAt is SetSSOEnabledInDotenv for the stack .env at path, of the install
// root installRoot.
//
// The .env must exist: one that holds only this key would be a stack .env without any of the
// secrets, so a missing file is an error. The previous file is kept as .env.prev (the backup
// the other .env writers use) and the new one is put in place atomically.
func SetSSOEnabledInDotenvAt(installRoot, path, value string) error {
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return fmt.Errorf("stack .env missing at %s: %s is not written to a new file (run Setup first)", path, SSOEnabledKey)
		}
		return err
	}
	onDisk, err := ParseDotenv(path)
	if err != nil {
		return err
	}
	if cur, ok := onDisk[SSOEnabledKey]; ok && cur == value {
		return nil
	}
	onDisk[SSOEnabledKey] = value
	if err := BackupDotenvBeforeInstall(installRoot); err != nil {
		return fmt.Errorf("stack .env backup: %w", err)
	}
	return RewriteDotenvAtomic(path, onDisk)
}
