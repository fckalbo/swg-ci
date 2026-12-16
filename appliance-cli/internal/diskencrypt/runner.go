package diskencrypt

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Runner invokes cryptsetup/clevis/tpm tools (injectable in tests).
type Runner struct {
	Root            string
	Device          string
	Mapper          string
	ScriptPath      string
	Exec            func(name string, args ...string) (string, error)
	Filesystem      func(root, rel string, mode os.FileMode, content []byte) error
	RecoveryPending string
	DisposableVM    bool // set only for explicit test runs (--i-am-a-disposable-vm)
}

func (r *Runner) prefixed(rel string) string {
	if r.Root == "" {
		return rel
	}
	return filepath.Join(r.Root, strings.TrimPrefix(rel, "/"))
}

// EnrolScriptPath is where the image installs first-boot-enrol.sh: 02-stage-appliance-tag.sh extracts the
// tree to /opt/amastan and install_disk_encryption_tree (packaging/host/disk-encryption.files) installs it
// 0755; amastan-luks-reencrypt-resume.service runs the same path.
const EnrolScriptPath = "/opt/amastan/scripts/productization/disk-encryption/first-boot-enrol.sh"

// DefaultScriptPath returns the installed enrol script (production default).
//
// It is never looked up relative to the working directory: Setup and amastan-priv run as root and keep
// the caller's working directory, so a scripts/productization/disk-encryption/first-boot-enrol.sh planted
// there would run as root. Test runs use the gated AMASTAN_DISK_ENROL_SCRIPT (ResolveScriptPath).
func DefaultScriptPath() string {
	return EnrolScriptPath
}

func (r *Runner) runScript(args ...string) error {
	lab := HostIsLabAppliance()
	if err := ValidateProductionEnrolEnv(r.DisposableVM, lab); err != nil {
		return err
	}
	script := r.ScriptPath
	if script == "" {
		script = ResolveScriptPath(r.DisposableVM, lab)
	}
	if r.Root != "" {
		args = append(args, "--root", r.Root)
	}
	if r.Device != "" && r.DisposableVM && TestOverridesActive() && !lab {
		args = append(args, "--device", r.Device)
	}
	if r.DisposableVM && TestOverridesActive() {
		args = append(args, "--i-am-a-disposable-vm")
	}
	cmd := exec.Command(script, args...) //nolint:gosec // fixed step names / flags
	env := ScriptEnvironment(r.DisposableVM, lab)
	if r.Mapper != "" {
		env = append(env, "AMASTAN_DISK_MAPPER="+r.Mapper)
	}
	if r.RecoveryPending != "" {
		env = append(env, "AMASTAN_RECOVERY_PENDING="+r.RecoveryPending)
	}
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// RunScriptStep executes one idempotent enrolment step in the bash driver.
func (r *Runner) RunScriptStep(step string) error {
	return r.runScript("--step", step)
}

// RunScriptResumeReencrypt runs the systemd resume hook entrypoint.
func (r *Runner) RunScriptResumeReencrypt() error {
	return r.runScript("--resume-reencrypt")
}

// ValidStep returns true for allowlisted step names.
func ValidStep(step string) bool {
	for _, s := range StepOrder {
		if s == step {
			return true
		}
	}
	return false
}
