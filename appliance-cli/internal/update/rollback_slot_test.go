package update_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

// W4-U rollback slots. The appliance runs N (1.1.0); previous/ keeps N-1 (1.0.0), the version a
// manual rollback goes back to. An update to 1.2.0 keeps its own rollback point (N) and only a
// healthy finish replaces previous/ with it.
const (
	envN      = "GOBLIN_CONTROL_IMAGE=goblin@sha256:n\nAMASTAN_PRODUCT_IMAGE_TAG=r1.1.0-n\nAMASTAN_RELEASE_VERSION=1.1.0\n"
	envNMinus = "AMASTAN_PRODUCT_IMAGE_TAG=r1.0.0-old\nAMASTAN_RELEASE_VERSION=1.0.0\n"
	// W9 Goblin pins (RULING (CTO) Q-GOBLIN-BRIDGE (B)): the update writes the bundle's Goblin pins
	// (fixtureGoblinImage) into release.env, no longer keeping N's; every other line is kept.
	envNext = "GOBLIN_CONTROL_IMAGE=goblin-control:1111111\nAMASTAN_PRODUCT_IMAGE_TAG=deadbeef\nAMASTAN_RELEASE_VERSION=1.2.0\n" +
		"GOBLIN_VENDORED_COMMIT=1111111111111111111111111111111111111111\nGOBLIN_RUNNER_IMAGE=goblin-runner:1111111\n"
)

func liveEnvPath(root string) string { return filepath.Join(root, "etc/amastan/release.env") }

func readText(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// onN puts the box on N with N-1 kept in previous/, and returns deps that report N installed.
func onN(t *testing.T, root string) update.Deps {
	t.Helper()
	writeFile(t, liveEnvPath(root), envN)
	writeFile(t, filepath.Join(update.PreviousDir(), "release.env"), envNMinus)
	deps := baseDeps(t)
	deps.InstalledVersion = func() (string, error) { return "1.1.0", nil }
	return deps
}

func mustKeepNMinus(t *testing.T) {
	t.Helper()
	if got := readText(t, filepath.Join(update.PreviousDir(), "release.env")); got != envNMinus {
		t.Fatalf("previous/ changed: %q, want the N-1 slot %q", got, envNMinus)
	}
}

func mustHaveNoPoint(t *testing.T) {
	t.Helper()
	for _, p := range []string{update.RollbackPointDir(), update.RollbackPointDir() + ".tmp", update.PreviousDir() + ".old"} {
		if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s left behind (err=%v)", p, err)
		}
	}
}

func timeoutDeps(deps update.Deps) update.Deps {
	start := deps.Now()
	calls := 0
	deps.Now = func() time.Time {
		calls++
		if calls > 4 {
			return start.Add(11 * time.Minute)
		}
		return start
	}
	restarts := 0
	deps.StackRestart = func() error { restarts++; return nil }
	deps.EdgeReady = func() (bool, error) { return restarts != 1, nil }
	return deps
}

// Problem 1: an update that fails after it took its rollback point used to overwrite previous/
// with N (snapshotPrevious) and auto-roll back from it: N-1 was gone. Now the run's own point
// holds N, the automatic rollback restores N from it, and previous/ still holds N-1.
func TestFailedApplyLeavesPreviousAndRestoresItsOwnPoint(t *testing.T) {
	cases := map[string]func(update.Deps) update.Deps{
		"health timeout": timeoutDeps,
		"restart failed": func(d update.Deps) update.Deps {
			n := 0
			d.StackRestart = func() error {
				n++
				if n == 1 {
					return errors.New("compose up failed")
				}
				return nil
			}
			return d
		},
		"docker load failed": func(d update.Deps) update.Deps {
			d.DockerLoad = func(string) error { return errors.New("no space left on device") }
			return d
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			root := testRoot(t)
			keys := genKeys(t, t.TempDir())
			bundle := buildBundle(t, root, "lite", "1.2.0", keys, false)
			deps := mutate(onN(t, root))
			task, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "test", Deps: deps})
			if err == nil || task == nil || task.State != "failed" {
				t.Fatalf("apply must fail: err=%v task=%+v", err, task)
			}
			mustKeepNMinus(t)
			if got := readText(t, liveEnvPath(root)); got != envN {
				t.Fatalf("live release.env %q, want N back %q", got, envN)
			}
			mustHaveNoPoint(t)
			st, err := update.ReadStatus()
			if err != nil {
				t.Fatal(err)
			}
			if !st.PreviousKept || st.PreviousVersion != "1.0.0" {
				t.Fatalf("status after the failed update: kept=%v version=%q, want N-1 1.0.0", st.PreviousKept, st.PreviousVersion)
			}
		})
	}
}

// The health-timeout offer and the automatic rollback both name N (the run's point), not N-1.
func TestHealthTimeoutRollsBackToTheRunsPointNotPrevious(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.2.0", keys, false)
	deps := timeoutDeps(onN(t, root))
	if _, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "cli", Deps: deps}); err == nil {
		t.Fatal("expected the health timeout")
	}
	recs := readTasks(t, "rollback")
	if len(recs) != 1 {
		t.Fatalf("rollback records: %v", recs)
	}
	if key, params := i18nOf(t, recs[0]["title"]); key != "task.title.rollback" || params["previous_version"] != "1.1.0" {
		t.Fatalf("automatic rollback title %s %v, want 1.1.0 (the version the update replaced)", key, params)
	}
}

// A healthy apply renames its point into previous/: previous/ then holds N (the bytes of the live
// release.env before the update), and no point, tmp or previous.old is left.
func TestHealthyApplyPromotesItsRollbackPoint(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.2.0", keys, false)
	deps := onN(t, root)
	task, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "test", Deps: deps})
	if err != nil || task.State != "done" {
		t.Fatalf("apply: %v %+v", err, task)
	}
	if got := readText(t, filepath.Join(update.PreviousDir(), "release.env")); got != envN {
		t.Fatalf("previous/ after a healthy update: %q, want N %q", got, envN)
	}
	mustHaveNoPoint(t)
	if got := readText(t, liveEnvPath(root)); got != envNext {
		t.Fatalf("live release.env %q", got)
	}
}

// The point is root-only (dir 0700, files 0600) while the run holds it, and is taken before any
// image is loaded.
func TestRollbackPointIsRootOnlyAndTakenBeforeLoad(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.2.0", keys, false)
	deps := onN(t, root)
	var checked bool
	deps.DockerLoad = func(string) error {
		checked = true
		fi, err := os.Lstat(update.RollbackPointDir())
		if err != nil {
			t.Errorf("no rollback point when images load: %v", err)
			return nil
		}
		if !fi.IsDir() || fi.Mode().Perm() != 0o700 {
			t.Errorf("rollback point mode %v, want a 0700 directory", fi.Mode())
		}
		env := filepath.Join(update.RollbackPointDir(), "release.env")
		efi, err := os.Lstat(env)
		if err != nil || efi.Mode().Perm() != 0o600 {
			t.Errorf("rollback point release.env: %v %v, want 0600", efi, err)
		}
		if got := readText(t, env); got != envN {
			t.Errorf("rollback point release.env %q, want N", got)
		}
		return nil
	}
	if _, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "test", Deps: deps}); err != nil {
		t.Fatal(err)
	}
	if !checked {
		t.Fatal("docker load never ran")
	}
}

// A pending point (an earlier run could not put it back) blocks a new update: nothing is changed,
// the task offers the rollback to the point's version, and the uploaded file stays.
func TestApplyRefusedWhileARollbackPointIsPending(t *testing.T) {
	root := testRoot(t)
	deps := onN(t, root)
	writeFile(t, filepath.Join(update.RollbackPointDir(), "release.env"), envN)
	if err := update.SaveState(&update.State{Phase: update.PhaseFailed, Error: "restore failed"}); err != nil {
		t.Fatal(err)
	}
	keys := genKeys(t, t.TempDir())
	src := buildBundle(t, root, "lite", "1.2.0", keys, false)
	up := filepath.Join(update.Root(), "upload", uploadID)
	if err := os.MkdirAll(filepath.Dir(up), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(src, up); err != nil {
		t.Fatal(err)
	}
	task, err := update.Apply(update.ApplyOptions{BundleDir: up, StartedBy: "admin-ui", Deps: deps})
	if err == nil || !strings.Contains(err.Error(), "roll back first") {
		t.Fatalf("apply with a pending point: %v", err)
	}
	if task == nil || task.Error == nil || task.Error.Next == nil || task.Error.Next.Key != "update.rollbackOffer" || task.Error.Next.Params["previous_version"] != "1.1.0" {
		t.Fatalf("refusal task %+v, want update.rollbackOffer 1.1.0", task)
	}
	st, err := update.LoadState()
	if err != nil || st.Phase != update.PhaseFailed || st.Error != "restore failed" {
		t.Fatalf("state changed by a refused apply: %+v %v", st, err)
	}
	mustKeepNMinus(t)
	mustExist(t, filepath.Join(update.RollbackPointDir(), "release.env"))
	mustExist(t, filepath.Join(up, "manifest.json"))
	if got := readText(t, liveEnvPath(root)); got != envN {
		t.Fatalf("live release.env changed: %q", got)
	}
}

// Status and a manual rollback follow the pending point (N), not previous/ (N-1); once restored
// the point goes and previous/ is the target again.
func TestManualRollbackRestoresThePendingPoint(t *testing.T) {
	root := testRoot(t)
	onN(t, root)
	writeFile(t, liveEnvPath(root), envNext) // the cut update had written 1.2.0
	writeFile(t, filepath.Join(update.RollbackPointDir(), "release.env"), envN)
	if err := update.SaveState(&update.State{Phase: update.PhaseFailed}); err != nil {
		t.Fatal(err)
	}
	if doc := statusDoc(t); doc["previous_kept"] != true || doc["previous_version"] != "1.1.0" {
		t.Fatalf("status with a pending point: %v", doc)
	}
	task, err := update.Rollback(update.RollbackOptions{StartedBy: "cli", Deps: baseDeps(t), Reason: "manual"})
	if err != nil || task.State != "done" {
		t.Fatalf("rollback: %v %+v", err, task)
	}
	if got := readText(t, liveEnvPath(root)); got != envN {
		t.Fatalf("live release.env %q, want the point's N", got)
	}
	mustKeepNMinus(t)
	mustHaveNoPoint(t)
	if doc := statusDoc(t); doc["previous_version"] != "1.0.0" {
		t.Fatalf("status after the point was restored: %v", doc)
	}
}

// A point left after an operation that ended (its removal was cut) is not a rollback target and
// goes at the next locked action.
func TestLeftoverPointAfterAnEndedRunIsIgnoredAndRemoved(t *testing.T) {
	root := testRoot(t)
	onN(t, root)
	writeFile(t, filepath.Join(update.RollbackPointDir(), "release.env"), "AMASTAN_RELEASE_VERSION=0.0.1\n")
	if err := update.SaveState(&update.State{Phase: update.PhaseDone}); err != nil {
		t.Fatal(err)
	}
	if doc := statusDoc(t); doc["previous_version"] != "1.0.0" {
		t.Fatalf("status names a leftover point: %v", doc)
	}
	if _, err := update.Rollback(update.RollbackOptions{StartedBy: "cli", Deps: baseDeps(t), Reason: "manual"}); err != nil {
		t.Fatal(err)
	}
	mustHaveNoPoint(t)
	if got := readText(t, liveEnvPath(root)); got != envNMinus {
		t.Fatalf("manual rollback restored %q, want previous/ N-1", got)
	}
}

// Boot recovery of an apply cut after a live change restores the run's point (N), never
// previous/ (N-1, two versions back).
func TestBootRecoverRestoresTheCutRunsPoint(t *testing.T) {
	for _, phase := range []string{update.PhaseLoadingImages, update.PhaseWritingRelease, update.PhaseHealthWait} {
		t.Run(phase, func(t *testing.T) {
			root := testRoot(t)
			onN(t, root)
			writeFile(t, liveEnvPath(root), envNext)
			writeFile(t, filepath.Join(update.RollbackPointDir(), "release.env"), envN)
			if err := update.SaveState(&update.State{Phase: phase, ReleaseVersion: "1.2.0"}); err != nil {
				t.Fatal(err)
			}
			task, err := update.BootRecover(baseDeps(t))
			if err != nil || task == nil || task.Kind != "rollback" || task.State != "done" {
				t.Fatalf("boot recover: %v %+v", err, task)
			}
			if got := readText(t, liveEnvPath(root)); got != envN {
				t.Fatalf("live release.env %q, want the point's N", got)
			}
			mustKeepNMinus(t)
			mustHaveNoPoint(t)
		})
	}
}

// An apply cut before anything live changed left nothing to restore: boot recovery restores
// nothing (old code rolled back to previous/ here) and marks the run failed.
func TestBootRecoverCutBeforeAnyLiveChangeRestoresNothing(t *testing.T) {
	for _, phase := range []string{update.PhaseSnapshotting, update.PhaseLoadingImages} {
		t.Run(phase, func(t *testing.T) {
			root := testRoot(t)
			onN(t, root)
			// A point cut half-way (never renamed into place) recorded nothing live.
			writeFile(t, filepath.Join(update.RollbackPointDir()+".tmp", "release.env"), "AMASTAN_RELEASE_VERSION=1.1.0\n")
			if err := update.SaveState(&update.State{Phase: phase, LastAppliedVersion: "1.1.0"}); err != nil {
				t.Fatal(err)
			}
			task, err := update.BootRecover(baseDeps(t))
			if err != nil || task != nil {
				t.Fatalf("boot recover: %v %+v, want nothing to restore", err, task)
			}
			if got := readText(t, liveEnvPath(root)); got != envN {
				t.Fatalf("live release.env %q, want N untouched", got)
			}
			mustKeepNMinus(t)
			mustHaveNoPoint(t)
			st, _ := update.LoadState()
			if st.Phase != update.PhaseFailed || !strings.Contains(st.Error, "nothing to restore") {
				t.Fatalf("state %+v", st)
			}
		})
	}
}

// An apply cut after a live change with no point on disk: nothing is guessed (previous/ is not
// N), an error is returned and the state says why.
func TestBootRecoverLateCutWithoutAPointRestoresNothing(t *testing.T) {
	root := testRoot(t)
	onN(t, root)
	writeFile(t, liveEnvPath(root), envNext)
	if err := update.SaveState(&update.State{Phase: update.PhaseHealthWait}); err != nil {
		t.Fatal(err)
	}
	if _, err := update.BootRecover(baseDeps(t)); err == nil || !strings.Contains(err.Error(), "no rollback point") {
		t.Fatalf("boot recover: %v", err)
	}
	if got := readText(t, liveEnvPath(root)); got != envNext {
		t.Fatalf("live release.env %q changed without a point", got)
	}
	mustKeepNMinus(t)
	if st, _ := update.LoadState(); st.Phase != update.PhaseFailed {
		t.Fatalf("phase %s", st.Phase)
	}
}

// A promotion cut at any step (health already passed) is finished by boot recovery: previous/
// ends up holding the point, previous.old/ and the point are gone, the phase is done.
func TestBootRecoverFinishesACutPromotion(t *testing.T) {
	cases := map[string]func(){
		"before the first rename": func() {
			writeFile(t, filepath.Join(update.RollbackPointDir(), "release.env"), envN)
		},
		"after previous moved aside": func() {
			if err := os.Rename(update.PreviousDir(), update.PreviousDir()+".old"); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(update.RollbackPointDir(), "release.env"), envN)
		},
		"after the point moved in": func() {
			if err := os.Rename(update.PreviousDir(), update.PreviousDir()+".old"); err != nil {
				t.Fatal(err)
			}
			writeFile(t, filepath.Join(update.PreviousDir(), "release.env"), envN)
		},
	}
	for name, cut := range cases {
		t.Run(name, func(t *testing.T) {
			root := testRoot(t)
			onN(t, root)
			writeFile(t, liveEnvPath(root), envNext)
			cut()
			if err := update.SaveState(&update.State{Phase: update.PhaseHealthOK, LastAppliedVersion: "1.2.0"}); err != nil {
				t.Fatal(err)
			}
			task, err := update.BootRecover(baseDeps(t))
			if err != nil || task != nil {
				t.Fatalf("boot recover: %v %+v (health passed: never roll back)", err, task)
			}
			if got := readText(t, filepath.Join(update.PreviousDir(), "release.env")); got != envN {
				t.Fatalf("previous/ %q, want the promoted point N", got)
			}
			mustHaveNoPoint(t)
			if got := readText(t, liveEnvPath(root)); got != envNext {
				t.Fatalf("live release.env changed: %q", got)
			}
			if st, _ := update.LoadState(); st.Phase != update.PhaseDone {
				t.Fatalf("phase %s", st.Phase)
			}
		})
	}
}

// Slot names under the update root are never followed: a symlink planted as rollback-point.tmp
// or previous.old is unlinked, its target untouched.
func TestSlotLeftoversAreNeverFollowed(t *testing.T) {
	root := testRoot(t)
	deps := onN(t, root)
	outside := t.TempDir()
	writeFile(t, filepath.Join(outside, "keep.txt"), "keep")
	for _, name := range []string{"rollback-point.tmp", "previous.old"} {
		if err := os.Symlink(outside, filepath.Join(update.Root(), name)); err != nil {
			t.Fatal(err)
		}
	}
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.2.0", keys, false)
	if _, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "test", Deps: deps}); err != nil {
		t.Fatal(err)
	}
	if got := readText(t, filepath.Join(outside, "keep.txt")); got != "keep" {
		t.Fatalf("followed a planted link: %q", got)
	}
	mustHaveNoPoint(t)
	if got := readText(t, filepath.Join(update.PreviousDir(), "release.env")); got != envN {
		t.Fatalf("previous/ %q", got)
	}
}

// The console's verify-only stage verb records "verified" only over an ended run: over a failed
// run whose point is pending, or a cut apply, the state stays (else the pending point would turn
// into a leftover and be removed, and boot recovery would not run).
func TestRecordVerifiedKeepsAnUnfinishedRun(t *testing.T) {
	root := testRoot(t)
	onN(t, root)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.2.0", keys, false)
	deps := baseDeps(t)
	deps.InstalledVersion = func() (string, error) { return "1.1.0", nil }
	vr, err := update.VerifyBundle(bundle, deps, "1.1.0")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(update.RollbackPointDir(), "release.env"), envN)
	for _, phase := range []string{update.PhaseFailed, update.PhaseHealthWait, update.PhaseRollingBack} {
		if err := update.SaveState(&update.State{Phase: phase, TaskID: "t-cut"}); err != nil {
			t.Fatal(err)
		}
		wrote, err := update.RecordVerified(vr)
		if err != nil || wrote {
			t.Fatalf("%s: wrote=%v err=%v", phase, wrote, err)
		}
		if st, _ := update.LoadState(); st.Phase != phase || st.TaskID != "t-cut" {
			t.Fatalf("%s: state overwritten: %+v", phase, st)
		}
	}
	// After an ended run (and after a failure whose point was put back) it records verified.
	if err := os.RemoveAll(update.RollbackPointDir()); err != nil {
		t.Fatal(err)
	}
	for _, phase := range []string{update.PhaseFailed, update.PhaseDone} {
		if err := update.SaveState(&update.State{Phase: phase}); err != nil {
			t.Fatal(err)
		}
		if wrote, err := update.RecordVerified(vr); err != nil || !wrote {
			t.Fatalf("%s: wrote=%v err=%v", phase, wrote, err)
		}
		if st, _ := update.LoadState(); st.Phase != update.PhaseVerified || st.ReleaseVersion != "1.2.0" {
			t.Fatalf("%s: %+v", phase, st)
		}
	}
}

// After a power loss the cut run's lock is still on disk. Boot recovery removes a lock that
// records another boot (its holder died with it) and recovers; a lock of this boot, or one that
// records no boot (older), still refuses it. Apply's lock records this boot.
func TestBootRecoverClearsALockFromAnEarlierBoot(t *testing.T) {
	if update.BootID() == "" {
		t.Fatal("no boot id readable on this host (/proc/sys/kernel/random/boot_id)")
	}
	cut := func(t *testing.T, root, lock string) {
		t.Helper()
		onN(t, root)
		writeFile(t, liveEnvPath(root), envNext)
		writeFile(t, filepath.Join(update.RollbackPointDir(), "release.env"), envN)
		if err := update.SaveState(&update.State{Phase: update.PhaseHealthWait}); err != nil {
			t.Fatal(err)
		}
		writeFile(t, update.LockPath(), lock)
	}
	t.Run("earlier boot", func(t *testing.T) {
		root := testRoot(t)
		cut(t, root, "pid=4242\nboot_id=00000000-0000-0000-0000-000000000000\n")
		task, err := update.BootRecover(baseDeps(t))
		if err != nil || task == nil || task.State != "done" {
			t.Fatalf("boot recover: %v %+v", err, task)
		}
		if got := readText(t, liveEnvPath(root)); got != envN {
			t.Fatalf("release.env %q", got)
		}
		if _, err := os.Lstat(update.LockPath()); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("lock left: %v", err)
		}
	})
	for name, lock := range map[string]string{
		"this boot":  "pid=4242\nboot_id=" + update.BootID() + "\n",
		"no boot id": "pid=4242\n",
	} {
		t.Run(name, func(t *testing.T) {
			root := testRoot(t)
			cut(t, root, lock)
			if _, err := update.BootRecover(baseDeps(t)); err == nil {
				t.Fatal("recovered while the lock may still be held")
			}
			if got := readText(t, liveEnvPath(root)); got != envNext {
				t.Fatalf("release.env changed under a held lock: %q", got)
			}
			if got := readText(t, update.LockPath()); got != lock {
				t.Fatalf("lock changed: %q", got)
			}
		})
	}
	t.Run("apply records this boot", func(t *testing.T) {
		root := testRoot(t)
		deps := onN(t, root)
		var lock string
		deps.DockerLoad = func(string) error { lock = readText(t, update.LockPath()); return nil }
		keys := genKeys(t, t.TempDir())
		if _, err := update.Apply(update.ApplyOptions{BundleDir: buildBundle(t, root, "lite", "1.2.0", keys, false), StartedBy: "test", Deps: deps}); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(lock, "boot_id="+update.BootID()+"\n") {
			t.Fatalf("lock %q does not record this boot", lock)
		}
	})
}
