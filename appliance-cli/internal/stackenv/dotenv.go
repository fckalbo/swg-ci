package stackenv

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ParseDotenv reads KEY=VALUE lines (no export). Missing file returns empty map.
func ParseDotenv(path string) (SecretVars, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return SecretVars{}, nil
		}
		return nil, err
	}
	defer f.Close()
	out := SecretVars{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = UnquoteDotenvValue(v)
	}
	return out, sc.Err()
}

// MergeDotenv writes merged vars to dest. Existing keys in onDisk are kept unless missing.
//
// New-install defaults (NewInstallDefaultKeys) follow their own rule: they are written when
// onDisk is empty, that is when this write creates the stack .env, and at no other time. A
// value in generated is ignored, so no caller can add one to an existing appliance; a line
// already on disk is kept as it is, whatever it says.
func MergeDotenv(dest string, onDisk SecretVars, generated SecretVars) error {
	merged := SecretVars{}
	for k, v := range onDisk {
		merged[k] = v
	}
	for k, v := range generated {
		if strings.TrimSpace(v) == "" {
			continue
		}
		if _, newInstallOnly := NewInstallDefaultKeys[k]; newInstallOnly {
			continue
		}
		if old, ok := merged[k]; ok && old != "" && !applyOwnedDotenvKey(k) {
			continue
		}
		merged[k] = v
	}
	if len(onDisk) == 0 {
		for k, v := range NewInstallDefaultKeys {
			merged[k] = v
		}
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o750); err != nil {
		return err
	}
	if err := WriteStagingDotenv(dest, merged); err != nil {
		return err
	}
	return os.Chmod(dest, 0o600)
}

// InstallDotenv merges vars into the stack .env and writes the per-service secrets files from
// the result. It is what the privileged verb stack-dotenv-install runs, and the priv-free path
// of tests and fake-record applies (same merge rules).
//
// The per-service files are written here, with the .env, because Setup renders the compose
// files right after this step (docker compose config, long before the first stack start) and a
// missing secrets/<service>.env is a hard compose error. A failure to write them fails the
// step. The .env and its .env.prev backup are left as the merge wrote them: the callers decide
// about a rollback (RestoreDotenvFromPrev), as before.
func InstallDotenv(vars SecretVars) error {
	dest := DotEnvPath()
	root := InstallRoot()
	if err := BackupDotenvBeforeInstall(root); err != nil {
		return err
	}
	onDisk, err := ParseDotenv(dest)
	if err != nil {
		return err
	}
	if err := MergeDotenv(dest, onDisk, vars); err != nil {
		return err
	}
	return WriteServiceSecretsFromDotenv(root, dest)
}

// DotenvContainsSecret returns true if path might leak a value (for tests).
func DotenvContainsSecret(path, secret string) bool {
	if secret == "" {
		return false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	return strings.Contains(string(b), secret)
}

// DotenvMode returns file mode bits.
func DotenvMode(path string) (os.FileMode, error) {
	st, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	return st.Mode().Perm(), nil
}

// EnsureJWTKeypair creates RSA JWT keys when absent (mode 0600 private).
func EnsureJWTKeypair() error {
	dir := JWTDir()
	priv := filepath.Join(dir, "private.pem")
	pub := filepath.Join(dir, "public.pem")
	if _, err := os.Stat(priv); err == nil {
		return nil
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	// OpenSSL-compatible path used in scripts/community/first-boot.sh — invoke openssl when on host.
	if _, err := execLookPath("openssl"); err == nil {
		return generateJWTOpenSSL(priv, pub)
	}
	return fmt.Errorf("openssl not available for JWT generation")
}

// applyOwnedDotenvKey reports keys whose value belongs to the current Setup
// apply rather than to the first one: plane addresses, the Admin UI scheme and
// FQDN, the admin password hash, pack/SKU tuning and release image pins.
// Generated secrets (database, Redis, Keycloak passwords) are NOT listed: the
// data volumes are initialised with the first value and must keep it.
// SWG_SSO_ENABLED is listed (W2-L): Setup validates and stores a compose command built for
// the switch of this apply, so the .env it validates with must carry that value too, also
// when an earlier attempt left another one. (After Setup the switch changes through
// runtime-set, which rewrites the .env itself.)
// SWG_*_MEM_LIMIT (the pack's container memory limits) are listed (proof36, grok fx36 P2): a box
// that first got sidecar 1536m kept it through every later apply, and its workers were
// OOM-killed. Stack start refreshes them too (prep_sku_mem_limits), for boxes that only update.
func applyOwnedDotenvKey(k string) bool {
	if strings.HasPrefix(k, "SWG_") && strings.HasSuffix(k, "_MEM_LIMIT") {
		return true
	}
	switch k {
	case "SWG_SSO_ENABLED":
		return true
	case "SWG_MGMT_IP", "SWG_DATA_IP", "ADMIN_UI_SCHEME", "SWG_ADMIN_FQDN",
		"ADMIN_PASSWORD_HASH", "ADMIN_USERNAME", "ENVIRONMENT", "SWG_APPLIANCE_MODE",
		"SWG_SKU", "SWG_PACK", "SWG_PACK_TYPE", "SWG_LAYOUT",
		"RBI_MAX_SESSIONS", "GOBLIN_LICENCE_MAX_SESSIONS",
		"AMASTAN_PRODUCT_IMAGE_TAG", "GOBLIN_CONTROL_IMAGE", "GOBLIN_RUNNER_IMAGE":
		return true
	}
	return false
}
