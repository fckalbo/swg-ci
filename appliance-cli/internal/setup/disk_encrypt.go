package setup

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

const (
	recoveryVerifyPath   = "/run/amastan/recovery-verify"
	manualPassphrasePath = "/run/amastan/disk-passphrase"
)

// PrivDiskRunner runs amastan-priv disk-enrol-step (injectable in tests).
type PrivDiskRunner interface {
	RunDiskEnrolStep(step string) error
}

type execPrivDisk struct{}

// privBinForTest is set only from setup/_test.go (same package); never set in release builds.
var privBinForTest string

func resolvePrivBin() string {
	if privBinForTest != "" {
		return privBinForTest
	}
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_PRIV_BIN"); ok && strings.TrimSpace(p) != "" {
		return strings.TrimSpace(p)
	}
	return diskencrypt.DefaultPrivBin
}

func markDiskEncryptionRequired() error {
	if diskencrypt.PrivDryRunAllowed() {
		return nil
	}
	if diskencrypt.PrivInProcessAllowed() {
		return diskencrypt.MarkDiskEncryptionRequired()
	}
	bin := resolvePrivBin()
	cmd := exec.Command(bin, "mark-disk-encryption-required") //nolint:gosec // fixed priv verb
	return runPrivQuiet(cmd)
}

// runPrivQuiet runs a priv helper without letting its output reach the
// terminal: Setup owns the screen, and stray stderr breaks the frame. On
// failure the last line of output is folded into the error so the step can
// show why.
func runPrivQuiet(cmd *exec.Cmd) error {
	out, err := cmd.CombinedOutput()
	if err == nil {
		return nil
	}
	if line := lastOutputLine(out); line != "" {
		return fmt.Errorf("%s: %w", line, err)
	}
	return err
}

func lastOutputLine(out []byte) string {
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if l := strings.TrimSpace(lines[i]); l != "" {
			return l
		}
	}
	return ""
}

// RunDiskVerifyFinalized runs the read-only verify-finalized enrolment step on the live LUKS device.
func (execPrivDisk) RunDiskVerifyFinalized() error {
	if diskencrypt.PrivDryRunAllowed() {
		return nil
	}
	if diskencrypt.PrivInProcessAllowed() {
		_ = os.Setenv("AMASTAN_PRIV_INVOKED", "1")
		disposable := diskencrypt.TestEnvValue("AMASTAN_I_AM_A_DISPOSABLE_VM") == "1"
		r := diskencrypt.Runner{
			ScriptPath:   diskencrypt.ResolveScriptPath(disposable, diskencrypt.HostIsLabAppliance()),
			DisposableVM: disposable,
		}
		if disposable && !diskencrypt.HostIsLabAppliance() {
			r.Device = diskencrypt.TestEnvValue("AMASTAN_DISK_DEVICE")
		}
		return diskencrypt.RunVerifyFinalized(r)
	}
	bin := resolvePrivBin()
	if _, err := os.Stat(bin); err != nil {
		return fmt.Errorf("amastan-priv not found at %s: cannot verify the live LUKS header; complete Storage (disk encryption) in the setup wizard first", bin)
	}
	cmd := exec.Command(bin, "disk-enrol-step", diskencrypt.StepVerifyFinalized) //nolint:gosec // fixed step
	cmd.Env = diskencrypt.ScriptEnvironment(false, diskencrypt.HostIsLabAppliance())
	cmd.Env = append(cmd.Env, "AMASTAN_PRIV_INVOKED=1")
	return runPrivQuiet(cmd)
}

func (execPrivDisk) RunDiskEnrolStep(step string) error {
	if diskencrypt.PrivDryRunAllowed() {
		return nil
	}
	if diskencrypt.PrivInProcessAllowed() {
		_ = os.Setenv("AMASTAN_PRIV_INVOKED", "1")
		disposable := diskencrypt.TestEnvValue("AMASTAN_I_AM_A_DISPOSABLE_VM") == "1"
		r := diskencrypt.Runner{
			ScriptPath:   diskencrypt.ResolveScriptPath(disposable, diskencrypt.HostIsLabAppliance()),
			DisposableVM: disposable,
		}
		if disposable && !diskencrypt.HostIsLabAppliance() {
			r.Device = diskencrypt.TestEnvValue("AMASTAN_DISK_DEVICE")
		}
		return diskencrypt.RunEnrolStep(r, step)
	}
	bin := resolvePrivBin()
	if _, err := os.Stat(bin); err != nil {
		return fmt.Errorf("amastan-priv not found at %s (install appliance-cli or set AMASTAN_PRIV_IN_PROCESS=1 for tests)", bin)
	}
	cmd := exec.Command(bin, "disk-enrol-step", step) //nolint:gosec // fixed step allowlist in priv
	cmd.Env = diskencrypt.ScriptEnvironment(false, diskencrypt.HostIsLabAppliance())
	cmd.Env = append(cmd.Env, "AMASTAN_PRIV_INVOKED=1")
	return runPrivQuiet(cmd)
}

// RunDiskEnrolUntilRecovery executes idempotent steps through reencrypt.
func RunDiskEnrolUntilRecovery(runner PrivDiskRunner) (pendingPath string, err error) {
	if runner == nil {
		runner = execPrivDisk{}
	}
	if err := markDiskEncryptionRequired(); err != nil {
		return "", err
	}
	st, err := diskencrypt.LoadState("")
	if err != nil {
		return "", err
	}
	for _, step := range []string{
		diskencrypt.StepUnlockBootstrap,
		diskencrypt.StepReencrypt,
	} {
		if !st.StepDone(step) {
			if err := runner.RunDiskEnrolStep(step); err != nil {
				return "", err
			}
		}
	}
	return diskencrypt.PendingRecoveryPath(""), nil
}

// BeginRecoveryStep generates the code once and runs add-recovery, or signals resume.
func BeginRecoveryStep(runner PrivDiskRunner) (string, error) {
	if runner == nil {
		runner = execPrivDisk{}
	}
	if enrolled, err := diskencrypt.RecoveryAlreadyEnrolled(""); err == nil && enrolled {
		return "", diskencrypt.ErrRecoveryAlreadyEnrolled
	}
	code, err := diskencrypt.PrepareRecoveryPending("")
	if err != nil {
		return "", err
	}
	if err := runner.RunDiskEnrolStep(diskencrypt.StepAddRecovery); err != nil {
		return "", err
	}
	return code, nil
}

// ReplaceRecoverySlot is not implemented in G1 (would add a slot, prove it, remove the old slot, then update the hash).
func ReplaceRecoverySlot(runner PrivDiskRunner) (string, error) {
	_ = runner
	return "", fmt.Errorf("recovery code already enrolled; to replace it, see docs/ops/disk-encryption.md (rotation not available in G1)")
}

// StageRecoveryVerify writes recovery code for remove-bootstrap (fixed path; survives sudo).
func StageRecoveryVerify(code string) error {
	if err := validateOperatorSecret(code, "recovery code", 1); err != nil {
		return err
	}
	if err := diskencrypt.ValidateRecoveryShape(code); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(recoveryVerifyPath), 0o750); err != nil {
		return err
	}
	return os.WriteFile(recoveryVerifyPath, []byte(code), 0o600)
}

// StageManualPassphrase writes operator passphrase for TPM-absent enrolment.
func StageManualPassphrase(pass string) error {
	if err := validateOperatorSecret(pass, "disk passphrase", 12); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(manualPassphrasePath), 0o750); err != nil {
		return err
	}
	return os.WriteFile(manualPassphrasePath, []byte(pass), 0o600)
}

// HostTPMPresent reports whether the kernel exposes a TPM char device (wizard UI).
func HostTPMPresent() bool {
	return tpmDevicePresent()
}

func tpmDevicePresent() bool {
	for _, p := range []string{"/dev/tpmrm0", "/dev/tpm0"} {
		if _, err := os.Stat(p); err == nil {
			return true
		}
	}
	return false
}

// ConfirmRecoveryAck verifies the operator retyped the last group, then runs remaining enrol steps.
func ConfirmRecoveryAck(lastGroup, expectedCode, manualPass string, runner PrivDiskRunner) error {
	if err := validateOperatorSecret(lastGroup, "recovery confirmation", 1); err != nil {
		return err
	}
	code := expectedCode
	if code == "" {
		return fmt.Errorf("recovery code required to continue setup")
	}
	want, err := diskencrypt.LastGroup(code)
	if err != nil {
		return err
	}
	if lastGroup != want {
		return fmt.Errorf("recovery confirmation does not match")
	}
	if err := StageRecoveryVerify(code); err != nil {
		return err
	}
	if !tpmDevicePresent() {
		if err := StageManualPassphrase(manualPass); err != nil {
			return err
		}
		defer func() { _ = os.Remove(manualPassphrasePath) }()
	}
	defer func() { _ = os.Remove(recoveryVerifyPath) }()
	if runner == nil {
		runner = execPrivDisk{}
	}
	for _, step := range []string{
		diskencrypt.StepTPMBind,
		diskencrypt.StepRemoveBootstrap,
		diskencrypt.StepFinalize,
	} {
		if err := runner.RunDiskEnrolStep(step); err != nil {
			return err
		}
	}
	return nil
}
