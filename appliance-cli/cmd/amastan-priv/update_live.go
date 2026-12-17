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
	deps.StackRestart = func() error { return liveStackRestart() }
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
	// PhaseStaging under the lock. Record verified so boot recovery will not
	// treat this as an in-flight apply (PhaseVerified ∉ ApplyPhases).
	st := &update.State{
		Phase:          update.PhaseVerified,
		BundleID:       vr.ManifestSHA256,
		ReleaseVersion: vr.Manifest.ReleaseVersion,
		ManifestSHA256: vr.ManifestSHA256,
	}
	return update.SaveState(st)
}

func liveUpdateApply(bundlePath, startedBy string) error {
	if _, err := update.ConfineUpdatePath(bundlePath); err != nil {
		return err
	}
	deps := update.DefaultDeps()
	deps.StackRestart = func() error { return liveStackRestart() }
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
	deps.StackRestart = func() error { return liveStackRestart() }
	_, err := update.Rollback(update.RollbackOptions{
		StartedBy: startedBy,
		Deps:      deps,
		Reason:    "manual",
	})
	return err
}

func liveUpdateBootRecover() error {
	deps := update.DefaultDeps()
	deps.StackRestart = func() error { return liveStackRestart() }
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
