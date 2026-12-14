package diskencrypt

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/sessionlock"
)

// ErrRecoveryAlreadyEnrolled is returned when add-recovery completed and the pending file is gone.
var ErrRecoveryAlreadyEnrolled = errors.New("recovery slot already enrolled; retype the recovery code to continue")

const (
	recoveryHashRel    = "etc/amastan/recovery.codehash"
	recoveryPendingRel = "run/amastan/disk-recovery-pending"
)

// RecoveryAlreadyEnrolled reports whether add-recovery finished and the pending file is gone.
func RecoveryAlreadyEnrolled(root string) (bool, error) {
	st, err := LoadState(root)
	if err != nil {
		return false, err
	}
	if !st.StepDone(StepAddRecovery) {
		return false, nil
	}
	_, err = os.Stat(PendingRecoveryPath(root))
	return os.IsNotExist(err), nil
}

// PrepareRecoveryPending generates a code and writes it to an ephemeral file (mode 0600).
// Plaintext has no trailing newline (key files are read byte-for-byte).
func PrepareRecoveryPending(root string) (code string, err error) {
	if pending, readErr := readPendingRecoveryCode(root); readErr == nil {
		return pending, nil
	}
	code, err = GenerateRecoveryCode()
	if err != nil {
		return "", err
	}
	if err := WritePendingRecoveryCode(root, code); err != nil {
		return "", err
	}
	return code, nil
}

// WritePendingRecoveryCode stages plaintext recovery code (no newline).
func WritePendingRecoveryCode(root, code string) error {
	path := filepath.Join(rootFor(root), recoveryPendingRel)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(code), 0o600)
}

func readPendingRecoveryCode(root string) (string, error) {
	path := filepath.Join(rootFor(root), recoveryPendingRel)
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	code := strings.TrimSpace(string(data))
	if err := ValidateRecoveryShape(code); err != nil {
		return "", err
	}
	return code, nil
}

func secureRemove(path string) {
	fi, err := os.Stat(path)
	if err != nil {
		return
	}
	size := fi.Size()
	if size > 0 {
		buf := make([]byte, min(size, 4096))
		_ = os.WriteFile(path, buf, 0o600)
	}
	_ = os.Remove(path)
}

// CommitRecoveryHashFromCode persists the hash and removes any pending file (bash may have wiped it already).
func CommitRecoveryHashFromCode(root string, code string) error {
	code = strings.TrimSpace(code)
	if code == "" {
		return errors.New("empty recovery code")
	}
	hash, err := sessionlock.HashRecoveryCode(code)
	if err != nil {
		return err
	}
	hashPath := filepath.Join(rootFor(root), recoveryHashRel)
	if err := os.MkdirAll(filepath.Dir(hashPath), 0o750); err != nil {
		return err
	}
	if err := os.WriteFile(hashPath, []byte(hash+"\n"), 0o600); err != nil {
		return err
	}
	secureRemove(filepath.Join(rootFor(root), recoveryPendingRel))
	return nil
}

// CommitRecoveryHash reads the pending file once (legacy) and delegates to CommitRecoveryHashFromCode.
func CommitRecoveryHash(root string) error {
	code, err := readPendingRecoveryCode(root)
	if err != nil {
		return err
	}
	return CommitRecoveryHashFromCode(root, code)
}

// PendingRecoveryPath returns where the one-time code is staged for the setup wizard.
func PendingRecoveryPath(root string) string {
	return filepath.Join(rootFor(root), recoveryPendingRel)
}

func rootFor(root string) string {
	if root == "" {
		return "/"
	}
	return root
}

// RunEnrolStep runs the bash step. add-recovery uses an existing pending file when present (wizard path).
func RunEnrolStep(r Runner, step string) error {
	if step == StepVerifyFinalized {
		return RunVerifyFinalized(r)
	}
	if !ValidStep(step) {
		return fmt.Errorf("unknown enrol step %q", step)
	}
	var recoveryCode string
	if step == StepAddRecovery {
		path := PendingRecoveryPath(r.Root)
		var err error
		recoveryCode, err = readPendingRecoveryCode(r.Root)
		if err != nil {
			recoveryCode, err = PrepareRecoveryPending(r.Root)
			if err != nil {
				return err
			}
		}
		r.RecoveryPending = path
	}
	alreadyHadRecovery := false
	if step == StepAddRecovery {
		if st, loadErr := LoadState(r.Root); loadErr == nil && st.StepDone(StepAddRecovery) {
			alreadyHadRecovery = true
		}
	}
	if err := r.RunScriptStep(step); err != nil {
		return err
	}
	if step == StepAddRecovery && !alreadyHadRecovery {
		if err := CommitRecoveryHashFromCode(r.Root, recoveryCode); err != nil {
			return err
		}
	}
	if step == StepFinalize {
		return MarkSetupDone(r.Root)
	}
	return nil
}

// MarkSetupDone sets setup_done in state (called when setup completes).
func MarkSetupDone(root string) error {
	st, err := LoadState(root)
	if err != nil {
		return err
	}
	st.SetupDone = true
	return SaveState(root, st)
}
