package stackenv

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// AdminNameKey holds the optional Admin UI host name. Empty means the Admin UI,
// its certificate and the Keycloak login use SWG_MGMT_IP
// (compose/admin-ui-https.yml: ${SWG_ADMIN_FQDN:-${SWG_MGMT_IP}}).
const AdminNameKey = "SWG_ADMIN_FQDN"

var dnsLabelRE = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

// ValidAdminName accepts a host name for the Admin UI: one or more DNS labels
// separated by dots (swg, swg.corp.example), at most 253 characters, with an
// optional trailing dot. It matches what admin-ui/docker-entrypoint.sh and
// scripts/runtime/certmgmt/admin_ui.py accept.
func ValidAdminName(name string) bool {
	name = strings.TrimSuffix(strings.TrimSpace(name), ".")
	if name == "" || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if !dnsLabelRE.MatchString(label) {
			return false
		}
	}
	return true
}

// NormalizeAdminName lower-cases the name and drops a trailing dot, the form the
// certificate SAN and Keycloak redirect URIs use.
func NormalizeAdminName(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

// SetDotenvKey sets key in the dotenv file at path, or removes it when value is
// empty, keeping every other line's value. The file is replaced atomically and
// stays 0600 (it holds the stack's generated secrets).
func SetDotenvKey(path, key, value string) error {
	vars, err := ParseDotenv(path)
	if err != nil {
		return err
	}
	if value == "" {
		if _, ok := vars[key]; !ok {
			return nil
		}
		delete(vars, key)
	} else {
		if vars[key] == value {
			return nil
		}
		vars[key] = value
	}
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".tmp")
	if err := WriteStagingDotenv(tmp, vars); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Chmod(path, 0o600)
}
