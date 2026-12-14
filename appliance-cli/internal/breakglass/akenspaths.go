package breakglass

import "path/filepath"

// Support user for breakglass SSH (G2 creates locked account).
const SupportSSHUser = "amastan-support"

const (
	// Root-owned keys live under /etc so amastan-support cannot extend access past window expiry.
	authorizedKeysDirRoot    = "/etc/amastan/breakglass/authorized_keys"
	authorizedKeysMode       = 0o644
	authorizedKeysDirMode    = 0o755
	legacyHomeAuthorizedKeys = "/home/amastan-support/.ssh/authorized_keys"
)

// ResolveAuthorizedKeysDir returns directory for root-owned support authorized_keys files.
func ResolveAuthorizedKeysDir() string {
	if p, ok := testEnv("AMASTAN_BREAKGLASS_AUTHORIZED_KEYS_DIR"); ok && p != "" {
		return p
	}
	return authorizedKeysDirRoot
}

// ResolveAuthorizedKeysPath returns the amastan-support authorized_keys file (root-owned, 0644).
func ResolveAuthorizedKeysPath() string {
	if p, ok := testEnv("AMASTAN_BREAKGLASS_AUTHORIZED_KEYS"); ok && p != "" {
		return p
	}
	return filepath.Join(authorizedKeysDirRoot, SupportSSHUser)
}

// SupportSSHDMatchSnippet is installed by G2 in sshd_config.d (see docs/ops/breakglass.md).
func SupportSSHDMatchSnippet() string {
	return `Match User amastan-support
    AuthorizedKeysFile /etc/amastan/breakglass/authorized_keys/%u
`
}
