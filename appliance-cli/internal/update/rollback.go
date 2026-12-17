package update

import (
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

// RollbackOptions controls rollback to the one previous slot.
type RollbackOptions struct {
	StartedBy string
	Deps      Deps
	Reason    string
	// HoldLock means caller already holds the update lock (e.g. mid-apply auto-rollback).
	HoldLock bool
}

// Rollback restores previous release.env (+ best-effort images already in the
// docker store) and restarts the stack. One previous slot only.
func Rollback(opts RollbackOptions) (*Task, error) {
	deps := opts.Deps
	if deps.Now == nil {
		deps.Now = time.Now
	}
	if deps.After == nil {
		deps.After = time.After
	}
	if err := EnsureLayout(); err != nil {
		return nil, err
	}
	if !opts.HoldLock {
		if err := AcquireLock(); err != nil {
			return nil, err
		}
		defer func() { _ = ReleaseLock() }()
		// A staging copy left by an interrupted apply (boot recovery) is not needed any more
		// (cleanup.go); previous/ is what this rollback restores and stays. With HoldLock, Apply
		// removes its own copy.
		defer sweepStaging("")
	}

	// The slot is read once, without following a symlink: the version the task names is the one
	// in the file restored below ("" = unknown, never the state's last applied version, which is
	// the version being left).
	prevBody, err := readPreviousReleaseEnv()
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("update: no previous slot to roll back to")
	}
	if err != nil {
		return nil, fmt.Errorf("update: previous slot unreadable: %w", err)
	}
	prevVersion := releaseVersionInEnv(prevBody)
	st, _ := LoadState()

	task := NewRollbackTask(opts.StartedBy, 1, prevVersion)
	_ = WriteTask(task)
	st2 := &State{Phase: PhaseRollingBack, TaskID: task.ID, Error: opts.Reason}
	if st != nil {
		st2.LastAppliedSHA256 = st.LastAppliedSHA256
		st2.LastAppliedVersion = st.LastAppliedVersion
		st2.PreviousVersion = st.PreviousVersion
		st2.ManifestSHA256 = st.ManifestSHA256
	}
	_ = SaveState(st2)

	task.SetStep(0, "task.now.rollbackPick", nil)
	_ = WriteTask(task)

	imgTotal := int64(1)
	task.SetStep(1, "task.now.updateLoad", &Measure{Unit: "images", Done: 0, Total: &imgTotal})
	_ = WriteTask(task)
	// Images from the previous slot remain in the docker store (not rmi'd until next success+GC).
	task.SetStep(1, "task.now.updateLoad", &Measure{Unit: "images", Done: 1, Total: &imgTotal})
	_ = WriteTask(task)

	// Restore previous release.env atomically.
	if err := atomicWrite(stackenv.ReleaseEnvPath(), prevBody, 0o644); err != nil {
		task.FailOfferRollback(err.Error(), prevVersion)
		_ = WriteTask(task)
		st2.Phase = PhaseFailed
		st2.Error = err.Error()
		_ = SaveState(st2)
		return task, err
	}

	task.SetStep(2, "task.now.updateRestart", nil)
	_ = WriteTask(task)
	if deps.StackRestart != nil {
		if err := deps.StackRestart(); err != nil {
			task.FailOfferRollback(err.Error(), prevVersion)
			_ = WriteTask(task)
			st2.Phase = PhaseFailed
			st2.Error = err.Error()
			_ = SaveState(st2)
			return task, err
		}
	}

	task.SetStep(3, "task.now.updateHealth", nil)
	_ = WriteTask(task)
	deadline := deps.Now().Add(time.Duration(HealthWaitSeconds) * time.Second)
	healthy := false
	for deps.Now().Before(deadline) {
		if deps.EdgeReady != nil {
			ok, err := deps.EdgeReady()
			if err == nil && ok {
				healthy = true
				break
			}
		}
		select {
		case <-deps.After(2 * time.Second):
		}
	}
	if !healthy {
		task.Fail("rollback health check failed", "update.refuseHealth")
		_ = WriteTask(task)
		st2.Phase = PhaseFailed
		st2.Error = "rollback_health_failed"
		_ = SaveState(st2)
		return task, fmt.Errorf("update: rollback health check failed")
	}

	st2.Phase = PhaseDone
	st2.Error = ""
	_ = SaveState(st2)
	task.Done()
	_ = WriteTask(task)
	return task, nil
}

// BootRecover starts rollback when state was left in an apply phase (power loss).
// PhaseHealthOK means health already passed — promote to done, never roll back.
func BootRecover(deps Deps) (*Task, error) {
	st, err := LoadState()
	if err != nil {
		return nil, err
	}
	if st.Phase == PhaseHealthOK {
		st.Phase = PhaseDone
		st.Error = ""
		if err := SaveState(st); err != nil {
			return nil, err
		}
		return nil, nil
	}
	if !NeedsBootRollback(st) {
		return nil, nil
	}
	return Rollback(RollbackOptions{
		StartedBy: "boot",
		Deps:      deps,
		Reason:    "boot_recover_apply_phase:" + st.Phase,
	})
}
