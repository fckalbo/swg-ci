package diskencrypt

import (
	"fmt"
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

// TestEnvValue is key's value when test overrides are active, "" otherwise (ResolveTestEnv).
func TestEnvValue(key string) string {
	v, _ := ResolveTestEnv(key)
	return v
}

// ResolveTestPath returns key's value when test overrides are active and it is set (not blank);
// otherwise fixed. A value the gate drops is named on stderr as ignored, as the shell starts do
// (W9-SEC1 R3); tag names the caller.
func ResolveTestPath(key, fixed, tag string) string {
	if p, ok := ResolveTestEnv(key); ok && strings.TrimSpace(p) != "" {
		return strings.TrimSpace(p)
	}
	if v, set := os.LookupEnv(key); set && strings.TrimSpace(v) != "" && strings.TrimSpace(v) != fixed {
		using := fixed
		if using == "" {
			using = "none"
		}
		fmt.Fprintf(os.Stderr, "%s: %s from the environment ignored (no disposable-VM marker): using %s\n", tag, key, using)
	}
	return fixed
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
