package main

import (
	"fmt"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

func liveUpdateStage(bundlePath string) error {
	if _, err := update.ConfineUpdatePath(bundlePath); err != nil {
		return err
	}
	deps := update.DefaultDeps()
	deps.StackRestart = func() error { return liveUpdateStackRestart() }
	installed, err := update.RequireInstalledVersion(deps)
	if err != nil {
		return err
	}
	if err := update.PrecheckFreeSpace(bundlePath, deps); err != nil {
		return err
	}
	vr, err := update.VerifyBundle(bundlePath, deps, installed)
	if err != nil {
		return err
	}
	if err := update.SharedPreCheck(vr.Manifest, deps); err != nil {
		return err
	}
	if err := update.EnsureLayout(); err != nil {
		return err
	}
	// Stage verb is verify-only: no staging bytes and no apply lock. Apply owns
	// PhaseStaging under the lock. Record verified (PhaseVerified ∉ ApplyPhases), except over an
	// unfinished update or rollback: its state (and the rollback point it keeps pending) stays.
	wrote, err := update.RecordVerified(vr)
	if err != nil {
		return err
	}
	if !wrote {
		fmt.Println("update: verified; an earlier update or rollback is not finished, so its state is kept (roll back or run update-boot-recover first)")
	}
	return nil
}

func liveUpdateApply(bundlePath, startedBy string) error {
	if _, err := update.ConfineUpdatePath(bundlePath); err != nil {
		return err
	}
	deps := update.DefaultDeps()
	deps.StackRestart = func() error { return liveUpdateStackRestart() }
	deps.UnitsChanged = refreshUnitsChanged
	deps.Notes = refreshNotes
	// Console and CLI share DefaultDeps + SharedPreCheck (fail closed). No probe may be nil.
	_, err := update.Apply(update.ApplyOptions{
		BundleDir: bundlePath,
		StartedBy: startedBy,
		Deps:      deps,
	})
	return err
}

func liveUpdateRollback(startedBy string) error {
	deps := update.DefaultDeps()
	deps.StackRestart = func() error { return liveUpdateStackRestart() }
	_, err := update.Rollback(update.RollbackOptions{
		StartedBy: startedBy,
		Deps:      deps,
		Reason:    "manual",
	})
	return err
}

func liveUpdateBootRecover() error {
	deps := update.DefaultDeps()
	deps.StackRestart = func() error { return liveUpdateStackRestart() }
	task, err := update.BootRecover(deps)
	if err != nil {
		return err
	}
	if task == nil {
		fmt.Println("update: no boot recovery needed")
	}
	return nil
}

func runUpdateVerb(verb string, args []string) error {
	switch verb {
	case priv.VerbUpdateStage:
		return liveUpdateStage(args[0])
	case priv.VerbUpdateApply:
		// Who started it (task record started_by): a fixed value the caller names, checked by
		// priv.Parse; none is a direct run at the console.
		if len(args) < 1 {
			return fmt.Errorf("update-apply needs a path")
		}
		who, err := priv.ParseUpdateStartedBy(args[1:])
		if err != nil {
			return err
		}
		return liveUpdateApply(args[0], who)
	case priv.VerbUpdateRollback:
		who, err := priv.ParseUpdateStartedBy(args)
		if err != nil {
			return err
		}
		return liveUpdateRollback(who)
	case priv.VerbUpdateBootRecover:
		return liveUpdateBootRecover()
	default:
		return fmt.Errorf("live verb %s not implemented", verb)
	}
}
