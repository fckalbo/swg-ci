package diskencrypt

import (
	"os"
	"path/filepath"
	"strings"
)

// ResolveRecoveryHashPath returns the recovery verifier path: the file
// CommitRecoveryHashFromCode writes during disk enrolment (/etc/amastan/recovery.codehash).
// It used to point at /var/lib/amastan/recovery.argon2, which nothing writes, so
// recovery unlock on the console always said "not configured".
func ResolveRecoveryHashPath() string {
	if p, ok := ResolveTestEnv("AMASTAN_RECOVERY_HASH"); ok && p != "" {
		return p
	}
	return "/" + recoveryHashRel
}

// ConsolePasswordHashPath is where Setup stores the console password hash.
const ConsolePasswordHashPath = "/etc/amastan/console-password.argon2"

// ResolveConsolePasswordHashPath returns the console password hash path.
func ResolveConsolePasswordHashPath() string {
	if p, ok := ResolveTestEnv("AMASTAN_CONSOLE_PASSWORD_HASH"); ok && p != "" {
		return p
	}
	return ConsolePasswordHashPath
}

// ResolvePAMHelperPath returns PAM helper binary path.
func ResolvePAMHelperPath() string {
	if p, ok := ResolveTestEnv("AMASTAN_PAM_HELPER"); ok && p != "" {
		return p
	}
	return filepath.Join("/usr/libexec/amastan", "amastan-pamverify")
}

// ResolvePrivAuditPath returns priv audit log path.
func ResolvePrivAuditPath() string {
	if p, ok := ResolveTestEnv("AMASTAN_PRIV_AUDIT"); ok && p != "" {
		return strings.TrimSpace(p)
	}
	return "/var/log/amastan/priv.log"
}

// ResolveTestEnv returns env value only when test overrides are active.
func ResolveTestEnv(key string) (string, bool) {
	if !TestOverridesActive() {
		return "", false
	}
	v, ok := os.LookupEnv(key)
	return v, ok
}

// StripTestGatedEnv unsets test-gated variables when the marker is not valid.
func StripTestGatedEnv() {
	if TestOverridesActive() {
		return
	}
	for _, k := range enrolTestEnvAllowlist {
		_ = os.Unsetenv(k)
	}
}
