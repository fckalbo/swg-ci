package update

import (
	"fmt"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

// ErrNothingToRollBack: the kept slot records the version running now.
type ErrNothingToRollBack struct{ Version string }

func (e ErrNothingToRollBack) Error() string {
	return fmt.Sprintf("update: version %s is kept for rollback and is the version running now; there is nothing to roll back to", e.Version)
}

// RollbackOptions controls a rollback to the kept slot.
type RollbackOptions struct {
	StartedBy string
	Deps      Deps
	Reason    string
	// HoldLock means caller already holds the update lock (e.g. mid-apply auto-rollback).
	HoldLock bool
}

// Rollback restores the slot a manual rollback restores (rollbackpoint.go: a pending rollback
// point, else previous/), restarts the stack and waits for health. Images of that slot remain in
// the docker store (not rmi'd until the next success + GC). A previous/ that records the installed
// version is refused (ErrNothingToRollBack). After a rollback from previous/, previous/ stays as
// it is: it then records the version running now, so status offers no rollback until the next
// healthy update replaces it.
func Rollback(opts RollbackOptions) (*Task, error) {
	t, _, err := rollbackFrom(opts, "")
	return t, err
}

// rollbackFrom runs a rollback from slot (rollbackPointName or previousName; "" picks it after
// settling the slots). restored reports whether the slot's bytes were put back in place (then a
// rollback point it came from is removed, whatever the restart and the health wait say).
func rollbackFrom(opts RollbackOptions, slot string) (task *Task, restored bool, err error) {
	deps := opts.Deps
	if deps.Now == nil {
		deps.Now = time.Now
	}
	if deps.After == nil {
		deps.After = time.After
	}
	if err := EnsureLayout(); err != nil {
		return nil, false, err
	}
	if !opts.HoldLock {
		if err := AcquireLock(); err != nil {
			return nil, false, err
		}
		defer func() { _ = ReleaseLock() }()
		// A staging copy left by an interrupted apply (boot recovery) is not needed any more
		// (cleanup.go); the slots are what this rollback restores and stay. With HoldLock, Apply
		// removes its own copy.
		defer sweepStaging("")
	}
	st, err := LoadState()
	if err != nil {
		return nil, false, fmt.Errorf("update: state unreadable; refusing to roll back: %w", err)
	}
	if slot == "" {
		pending, err := settleSlots(st)
		if err != nil {
			return nil, false, err
		}
		slot = previousName
		if pending {
			slot = rollbackPointName
		}
	}

	// The slot is read once, without following a symlink: the version the task names is the one
	// in the file restored below ("" = unknown, never the state's last applied version, which is
	// the version being left).
	prevVersion, kept, err := slotRelease(slot)
	if err != nil {
		return nil, false, fmt.Errorf("update: previous slot unreadable: %w", err)
	}
	if !kept {
		return nil, false, fmt.Errorf("update: no previous slot to roll back to")
	}
	// previous/ recording the version installed now (e.g. after a rollback from it): rolling back
	// would change nothing. Refused before any record or change (the agent refuses it first).
	if installed, err := installedReleaseVersion(); err == nil && sameAsInstalled(st, slot, prevVersion, installed) {
		return nil, false, ErrNothingToRollBack{Version: prevVersion}
	}

	task = NewRollbackTask(opts.StartedBy, 1, prevVersion)
	_ = WriteTask(task)
	st2 := &State{Phase: PhaseRollingBack, TaskID: task.ID, Error: opts.Reason}
	st2.LastAppliedSHA256 = st.LastAppliedSHA256
	st2.LastAppliedVersion = st.LastAppliedVersion
	st2.PreviousVersion = st.PreviousVersion
	st2.ManifestSHA256 = st.ManifestSHA256
	// rolling_back must be on disk before anything is restored: a cut rollback is then run again
	// from the same slot (a pending point stays pending until its bytes are back).
	if err := SaveState(st2); err != nil {
		task.Fail("could not record the rollback before starting it: "+err.Error(), "update.refuseHealth")
		_ = WriteTask(task)
		return task, false, err
	}
	// Ends a rollback: the outcome is on disk first, then a rollback point it restored goes.
	finish := func(restored bool) {
		_ = SaveState(st2)
		if restored && slot == rollbackPointName {
			discardRollbackPoint()
		}
	}

	task.SetStep(0, "task.now.rollbackPick", nil)
	_ = WriteTask(task)

	imgTotal := int64(1)
	task.SetStep(1, "task.now.updateLoad", &Measure{Unit: "images", Done: 0, Total: &imgTotal})
	_ = WriteTask(task)
	// Images from the slot remain in the docker store (not rmi'd until next success+GC).
	task.SetStep(1, "task.now.updateLoad", &Measure{Unit: "images", Done: 1, Total: &imgTotal})
	_ = WriteTask(task)

	if _, err := restoreSlot(slot); err != nil {
		// Not all is back: the slot stays, and rolling back again is the way out.
		task.FailOfferRollback(err.Error(), prevVersion)
		_ = WriteTask(task)
		st2.Phase = PhaseFailed
		st2.Error = err.Error()
		finish(false)
		return task, false, err
	}
	// W9 UPDATE-ARGV: then the stored compose line the slot kept (nothing for an older slot).
	keptArgv, err := slotRuntimeArgv(slot)
	if err == nil {
		err = RestoreRuntimeArgv(stackenv.RuntimeEnvPath(), keptArgv)
	}
	if err != nil {
		task.FailOfferRollback(err.Error(), prevVersion)
		_ = WriteTask(task)
		st2.Phase = PhaseFailed
		st2.Error = err.Error()
		finish(false)
		return task, false, err
	}

	task.SetStep(2, "task.now.updateRestart", nil)
	_ = WriteTask(task)
	if deps.StackRestart != nil {
		if err := deps.StackRestart(); err != nil {
			// The slot's bytes are back (its version is the installed one now): rolling back to it
			// again would change nothing, so it is not offered.
			task.Fail(err.Error(), "update.refuseHealth")
			_ = WriteTask(task)
			st2.Phase = PhaseFailed
			st2.Error = err.Error()
			finish(true)
			return task, true, err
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
		finish(true)
		return task, true, fmt.Errorf("update: rollback health check failed")
	}

	st2.Phase = PhaseDone
	st2.Error = ""
	finish(true)
	task.Done()
	_ = WriteTask(task)
	return task, true, nil
}

// BootRecover finishes what a cut update or rollback left (power loss), under the update lock:
//   - health_ok: health passed; the rollback point's promotion to previous/ is finished and the
//     phase set to done. Never rolls back.
//   - a cut apply or rollback with a pending rollback point: the point is restored (never
//     previous/, which holds the version before the one the cut run replaced).
//   - a cut manual rollback from previous/ (rolling_back, no point): it is run again.
//   - an apply cut before anything live changed (no point needed): nothing is restored; the
//     state is set to failed so the page stops showing it as running.
//   - an apply cut after a live change with no rollback point on disk: nothing is guessed; the
//     state is set to failed and an error returned (check the appliance at the console).
func BootRecover(deps Deps) (*Task, error) {
	st, err := LoadState()
	if err != nil {
		return nil, err
	}
	if st.Phase != PhaseHealthOK && st.Phase != PhaseRollingBack && !NeedsBootRollback(st) {
		return nil, nil
	}
	if err := EnsureLayout(); err != nil {
		return nil, err
	}
	// After a power loss the lock of the cut run is still on disk; its holder died with that boot.
	clearLockFromAnEarlierBoot()
	if err := AcquireLock(); err != nil {
		return nil, err
	}
	defer func() { _ = ReleaseLock() }()
	defer sweepStaging("")

	cut := st.Phase
	pending, err := settleSlots(st)
	if err != nil {
		return nil, err
	}
	if cut == PhaseHealthOK {
		return nil, nil // settleSlots promoted the point and saved done
	}
	opts := RollbackOptions{StartedBy: "boot", Deps: deps, Reason: "boot_recover_apply_phase:" + cut, HoldLock: true}
	switch {
	case pending:
		t, _, err := rollbackFrom(opts, rollbackPointName)
		return t, err
	case cut == PhaseRollingBack:
		opts.Reason = "boot_recover_rollback"
		t, _, err := rollbackFrom(opts, previousName)
		return t, err
	case !liveChangePhases[cut]:
		st.Phase = PhaseFailed
		st.Error = "boot_recover: the update was cut in phase " + cut + ", before anything live changed; nothing to restore"
		return nil, SaveState(st)
	default:
		st.Phase = PhaseFailed
		st.Error = "boot_recover: the update was cut in phase " + cut + " and left no rollback point; nothing was restored (check the appliance at the console)"
		_ = SaveState(st)
		return nil, fmt.Errorf("update: %s", st.Error)
	}
}
