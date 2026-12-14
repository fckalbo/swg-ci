// Package stackenv writes /opt/amastan/.env and runtime planes for setup apply (D-12).
package stackenv

import (
	"os"
	"path/filepath"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

const (
	DefaultProductInstallRoot = "/opt/amastan"
	defaultInstallRoot        = DefaultProductInstallRoot
	defaultRuntimeEnv         = "/etc/amastan/runtime.env"
	defaultSetupDone          = "/etc/amastan/setup.done"
	defaultStaging            = "/run/amastan/setup-dotenv.staging"
	defaultLicenseFile        = "/etc/amastan/swg-license.key"
)

// InstallRoot is the product compose tree (test: AMASTAN_INSTALL_ROOT or priv live root).
func InstallRoot() string {
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_INSTALL_ROOT"); ok && p != "" {
		return p
	}
	if r, ok := diskencrypt.ResolveTestEnv("AMASTAN_PRIV_LIVE_ROOT"); ok && r != "" {
		return filepath.Join(r, "opt", "amastan")
	}
	return defaultInstallRoot
}

// DotEnvPath is the stack secrets file (mode 0600).
func DotEnvPath() string {
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_DOTENV_FORCE"); ok && p != "" {
		return p
	}
	return filepath.Join(InstallRoot(), ".env")
}

// RuntimeEnvPath is persisted compose argv and plane IPs.
func RuntimeEnvPath() string {
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_RUNTIME_ENV_FORCE"); ok && p != "" {
		return p
	}
	return defaultRuntimeEnv
}

// SetupDonePath marks setup complete (amastan-stack.service ConditionPathExists).
func SetupDonePath() string {
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_SETUP_DONE"); ok && p != "" {
		return p
	}
	if r, ok := diskencrypt.ResolveTestEnv("AMASTAN_PRIV_LIVE_ROOT"); ok && r != "" {
		return filepath.Join(r, "etc/amastan/setup.done")
	}
	return defaultSetupDone
}

// DotenvStagingPath is a short-lived merge file before stack-dotenv-install.
func DotenvStagingPath() string {
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_DOTENV_STAGING"); ok && p != "" {
		return p
	}
	return defaultStaging
}

// LicenseKeyFile is the sealed Community token path on appliance images.
func LicenseKeyFile() string {
	return defaultLicenseFile
}

// JWTDir returns config/jwt under the install root.
func JWTDir() string {
	return filepath.Join(InstallRoot(), "config", "jwt")
}

// EnsureInstallDirs creates install root and jwt dir when running in test roots.
func EnsureInstallDirs() error {
	root := InstallRoot()
	if err := os.MkdirAll(root, 0o750); err != nil {
		return err
	}
	return os.MkdirAll(JWTDir(), 0o750)
}
