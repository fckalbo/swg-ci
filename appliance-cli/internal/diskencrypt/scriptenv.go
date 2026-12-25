package diskencrypt

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// EnrolEnvVar documents production vs test-gated script environment (first-boot-enrol.sh).
var EnrolEnvVar = map[string]string{
	"AMASTAN_BOOTSTRAP_KEY_FILE":          "test-gated",
	"AMASTAN_DISK_DEVICE":                 "test-gated",
	"AMASTAN_DISK_MAPPER":                 "test-gated",
	"AMASTAN_DISK_CALL_LOG":               "test-gated",
	"AMASTAN_DISK_ENROL_SCRIPT":           "test-gated",
	"AMASTAN_DISK_ENCRYPT_ROOT":           "test-gated",
	"AMASTAN_FORCE_TPM_ABSENT":            "test-gated",
	"AMASTAN_I_AM_A_DISPOSABLE_VM":        "test-gated",
	"AMASTAN_PRINT_TTY":                   "test-gated",
	"AMASTAN_PRIV_DRY":                    "test-gated",
	"AMASTAN_PRIV_IN_PROCESS":             "test-gated",
	"AMASTAN_PRIV_BIN":                    "test-gated",
	"AMASTAN_RECOVERY_PENDING":            "test-gated",
	"AMASTAN_RECOVERY_VERIFY_FILE":        "test-gated",
	"AMASTAN_DISK_PASSPHRASE_FILE":        "test-gated",
	"AMASTAN_REENCRYPT_RESILIENCE":        "test-gated",
	"AMASTAN_SKIP_INITRAMFS":              "test-gated",
	"AMASTAN_DISK_ENCRYPTION_REQUIRED":    "test-gated",
	"AMASTAN_PRIV_INVOKED":                "production",
	"AMASTAN_PRIV_AUDIT":                  "test-gated",
	"AMASTAN_RECOVERY_HASH":               "test-gated",
	"AMASTAN_CONSOLE_PASSWORD_HASH":       "test-gated",
	"AMASTAN_CONSOLE_PASSWORD_STAGING":    "test-gated",
	"AMASTAN_SETUP_DRAFT":                 "test-gated",
	"AMASTAN_EDITION_FILE":                "test-gated",
	"AMASTAN_PAM_HELPER":                  "test-gated",
	"AMASTAN_DISPOSABLE_VM_MARKER":        "test-gated",
	"AMASTAN_LAB_APPLIANCE_MARKER":        "test-gated",
	"AMASTAN_IMAGE_BUILD_MARKER":          "test-gated",
	"AMASTAN_IMAGE_BUILD_HOSTNAME":        "test-gated",
	"AMASTAN_IMAGE_BUILD":                 "test-gated",
	"AMASTAN_IMAGE_BUILD_HOSTNAME_ACTUAL": "test-gated",
	"AMASTAN_INSTALL_ROOT":                "test-gated",
	"INVOCATION_ID":                       "production",
}

func init() {
	enrolTestEnvAllowlist = TestGatedEnvVars()
}

var enrolTestEnvAllowlist []string

var enrolAlwaysAllow = []string{
	"PATH",
	"HOME",
	"USER",
	"LOGNAME",
	"SHELL",
	"LANG",
	"LC_ALL",
	"LC_CTYPE",
	"TZ",
	"AMASTAN_PRIV_INVOKED",
}

// ScriptEnvironment builds the environment passed to first-boot-enrol.sh.
func ScriptEnvironment(disposableVM, labAppliance bool) []string {
	testHost := disposableVM && TestOverridesActive() && !labAppliance
	out := make(map[string]string)
	for _, k := range enrolAlwaysAllow {
		if v, ok := os.LookupEnv(k); ok {
			out[k] = k + "=" + v
		}
	}
	if testHost {
		for _, k := range enrolTestEnvAllowlist {
			if v, ok := os.LookupEnv(k); ok {
				out[k] = k + "=" + v
			}
		}
	}
	keys := make([]string, 0, len(out))
	for k := range out {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	env := make([]string, 0, len(keys))
	for _, k := range keys {
		env = append(env, out[k])
	}
	return env
}

// LabApplianceMarker is the break-glass marker that blocks disposable test env forwarding.
const LabApplianceMarker = "/etc/amastan/lab-appliance"

// HostIsLabAppliance reports whether test env overrides must not reach enrol scripts.
func HostIsLabAppliance() bool {
	_, err := os.Stat(LabApplianceMarker)
	return err == nil
}

// ResolveScriptPath returns the enrol script for this invocation.
func ResolveScriptPath(disposableVM, labAppliance bool) string {
	if disposableVM && TestOverridesActive() && !labAppliance {
		if p := strings.TrimSpace(TestEnvValue("AMASTAN_DISK_ENROL_SCRIPT")); p != "" {
			return p
		}
	}
	return DefaultScriptPath()
}

// DefaultPrivBin is the packaged install location (015-build-amastan-cli.sh, amastan-ssh-gate).
const DefaultPrivBin = "/usr/local/sbin/amastan-priv"

// ValidateProductionEnrolEnv returns an error if a dangerous test variable is set without allowlist.
func ValidateProductionEnrolEnv(disposableVM, labAppliance bool) error {
	if disposableVM && TestOverridesActive() && !labAppliance {
		return nil
	}
	for _, k := range enrolTestEnvAllowlist {
		if k == "AMASTAN_I_AM_A_DISPOSABLE_VM" {
			continue
		}
		if _, ok := os.LookupEnv(k); ok {
			return fmt.Errorf("refusing enrol with test variable %s set on production host", k)
		}
	}
	return nil
}

// PrivDryRunAllowed is true only with disposable marker file and in-process test mode.
func PrivDryRunAllowed() bool {
	if TestEnvValue("AMASTAN_PRIV_IN_PROCESS") != "1" || TestEnvValue("AMASTAN_PRIV_DRY") != "1" {
		return false
	}
	return TestOverridesActive()
}

// PrivInProcessAllowed allows wizard tests to call enrol steps without amastan-priv.
func PrivInProcessAllowed() bool {
	if TestEnvValue("AMASTAN_PRIV_IN_PROCESS") != "1" {
		return false
	}
	return TestOverridesActive()
}

// SelftestRootOverride is honoured only with disposable marker (never live priv).
func SelftestRootOverride() string {
	if !TestOverridesActive() {
		return ""
	}
	return filepath.Clean(strings.TrimSpace(TestEnvValue("AMASTAN_DISK_ENCRYPT_ROOT")))
}
