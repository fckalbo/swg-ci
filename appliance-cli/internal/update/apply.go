package update

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/safefs"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
	"golang.org/x/sys/unix"
)

// afterStageHook runs after members are staged and before the first re-verify /
// DockerLoad. Production leaves it nil; tests set it from export_test.go only.
var afterStageHook func(stageDir string)

// ApplyOptions controls apply.
type ApplyOptions struct {
	BundleDir string
	StartedBy string
	Deps      Deps
	// SkipAgentApply is always true in round 2 (agent bytes may ride; never applied).
	SkipAgentApply bool
}

// Apply runs verify-before-write → pre-checks → rollback point → load → stage config →
// reversible migrations → atomic release.env → restart → health wait. On health timeout, starts
// rollback automatically.
//
// Ordering (CTO W4-U r3): signature + member digests + SBOM + version are read
// from the bundle IN PLACE before any byte is copied under the update root;
// size/free-space is checked before any copy; staging happens only after verify;
// src==dst never deletes.
//
// Rollback slots (rollbackpoint.go): the run keeps its own rollback point (rollback-point/) before
// anything live changes; its automatic rollback restores that point, and previous/ (what a manual
// rollback restores) changes only when the run finishes healthy (the point is renamed into place).
// A refused or failed run leaves previous/ as it was.
func Apply(opts ApplyOptions) (*Task, error) {
	deps := opts.Deps
	if deps.Now == nil {
		deps.Now = time.Now
	}
	if deps.After == nil {
		deps.After = time.After
	}
	opts.SkipAgentApply = true // round 2 lock

	// From the first step to the end, before the update lock: amastan-agent never removes the
	// upload/incoming slot this run reads (cleanup.go HoldIntent).
	releaseIntent, err := HoldIntent()
	if err != nil {
		return earlyRefuseTask(opts.StartedBy, err)
	}
	defer releaseIntent()

	installed, err := RequireInstalledVersion(deps)
	if err != nil {
		return earlyRefuseTask(opts.StartedBy, err)
	}

	// §1.2: free-space then verify IN PLACE — no EnsureLayout / lock / state yet
	// (tampered / refuse → zero content bytes under /var/lib/amastan/update).
	if err := precheckFreeSpace(opts.BundleDir, deps); err != nil {
		return earlyRefuseTask(opts.StartedBy, err)
	}
	vr, err := VerifyBundle(opts.BundleDir, deps, installed)
	if err != nil {
		return earlyRefuseTask(opts.StartedBy, err)
	}

	// Shared pre-check before any write under the update root (fail closed).
	if err := SharedPreCheck(vr.Manifest, deps); err != nil {
		return earlyRefuseTask(opts.StartedBy, err)
	}

	// Staging / lock / state only after verify + pre-check.
	if err := EnsureLayout(); err != nil {
		return nil, err
	}
	if err := AcquireLock(); err != nil {
		return nil, err
	}
	defer func() { _ = ReleaseLock() }()
	// What an earlier run left decides whether this one may start (state.json untouched when it
	// may not; the uploaded file stays for a retry).
	prior, err := LoadState()
	if err != nil {
		return earlyRefuseTask(opts.StartedBy, fmt.Errorf("update: state unreadable: %w", err))
	}
	if t, err := refuseUnsettled(opts.StartedBy, prior); err != nil {
		return t, err
	}
	// Under the lock (cleanup.go): staging copies an interrupted run left go now; the upload or
	// incoming slot this run reads goes when it ends, whatever the result (deferred, so it runs
	// before the lock is released).
	sweepStaging(opts.BundleDir)
	defer removeBundleSlot(opts.BundleDir)

	task := NewUpdateTask(opts.StartedBy, int64(len(vr.Manifest.Images)), vr.Manifest.SizeBytes)
	_ = WriteTask(task)

	st := &State{Phase: PhaseVerifying, TaskID: task.ID, BundleID: vr.ManifestSHA256, ReleaseVersion: vr.Manifest.ReleaseVersion, ManifestSHA256: vr.ManifestSHA256}
	// The last good update stays recorded (status, and the replay gate VerifyBundle reads) until
	// this one is confirmed healthy: a run that fails or is cut no longer erases it.
	st.keepLastGood(prior)
	_ = SaveState(st)

	task.SetStep(1, "task.now.updateVerify", nil)
	task.Result = map[string]any{
		"image_total":    len(vr.Manifest.Images),
		"agent_deferred": vr.Manifest.AgentPackage != nil && vr.Manifest.AgentPackage.Present,
	}
	imgTotal := int64(len(vr.Manifest.Images))
	task.SetStep(0, "task.now.updateRead", &Measure{Unit: "bytes", Done: vr.Manifest.SizeBytes, Total: &vr.Manifest.SizeBytes})
	_ = WriteTask(task)

	st.Phase = PhaseStaging
	_ = SaveState(st)

	stageID := vr.ManifestSHA256[:min(12, len(vr.ManifestSHA256))]
	stageDir := filepath.Join(StagingDir(), stageID)
	// The staging copy is only needed until images and config are installed; rollback restores
	// the rollback point or previous/, never staging/.
	defer removeStagingCopy(stageID)
	if err := refuseSymlinks(StagingDir()); err != nil {
		return failApply(task, st, err)
	}
	// Stage ONLY signed members (never the whole tree — post-sign pads stay out).
	if err := stageManifestMembers(vr.BundleDir, stageDir, vr.Manifest); err != nil {
		return failApply(task, st, err)
	}
	if afterStageHook != nil {
		afterStageHook(stageDir)
	}

	// The phase is on disk before the point exists, so a cut from here on is recovered from it.
	st.Phase = PhaseSnapshotting
	if err := SaveState(st); err != nil {
		return failApply(task, st, err)
	}
	pointVersion, err := takeRollbackPoint(vr.Manifest, task.ID, vr.ManifestSHA256)
	if err != nil {
		return failApply(task, st, fmt.Errorf("update: keep the rollback point: %w", err))
	}
	// Nothing live changed yet: the failure is recorded, then the point goes.
	fail := func(err error) (*Task, error) {
		t, e := failApply(task, st, err)
		discardRollbackPoint()
		return t, e
	}
	// Live files changed but the stack was not restarted: the point's bytes go back in place
	// (no restart: the running services never loaded the new ones). If that fails the point stays
	// pending for a manual rollback or update-boot-recover.
	undo := func(cause error) (*Task, error) {
		if _, rerr := restoreSlot(rollbackPointName); rerr != nil {
			err := fmt.Errorf("%w; putting the rollback point back failed: %v", cause, rerr)
			t, e := failApply(task, st, err)
			task.FailOfferRollback(err.Error(), pointVersion)
			_ = WriteTask(task)
			return t, e
		}
		// W9 UPDATE-ARGV: then the stored compose line the point kept.
		kept, rerr := slotRuntimeArgv(rollbackPointName)
		if rerr == nil {
			rerr = RestoreRuntimeArgv(stackenv.RuntimeEnvPath(), kept)
		}
		if rerr != nil {
			err := fmt.Errorf("%w; putting the stored compose argv back failed: %v", cause, rerr)
			t, e := failApply(task, st, err)
			task.FailOfferRollback(err.Error(), pointVersion)
			_ = WriteTask(task)
			return t, e
		}
		return fail(cause)
	}

	task.SetStep(2, "task.now.updateLoad", &Measure{Unit: "images", Done: 0, Total: &imgTotal})
	_ = WriteTask(task)
	st.Phase = PhaseLoadingImages
	_ = SaveState(st)

	// TOCTOU: re-verify ALL staged inputs (members/images/config/Wasm/SBOM/agent)
	// before the first DockerLoad so a late mismatch never leaves images loaded.
	if err := reverifyStagedOrWipe(stageDir, vr.Manifest); err != nil {
		return fail(err)
	}
	// W9 Goblin pins: what release.env gets, from the re-verified staged copy (refused at verify
	// when missing or malformed; a staged copy that no longer parses refuses here, before any load).
	if vr.Manifest.goblinPins, err = bundleGoblinPins(stageDir, vr.Manifest); err != nil {
		return fail(err)
	}

	for i, img := range vr.Manifest.Images {
		tarPath := filepath.Join(stageDir, img.Bundle)
		if deps.DockerLoad == nil {
			return fail(fmt.Errorf("update: docker load not configured"))
		}
		if err := deps.DockerLoad(tarPath); err != nil {
			return fail(err)
		}
		done := int64(i + 1)
		task.SetStep(2, "task.now.updateLoad", &Measure{Unit: "images", Done: done, Total: &imgTotal})
		_ = WriteTask(task)
	}

	st.Phase = PhaseInstallingConfig
	if err := SaveState(st); err != nil {
		return fail(err)
	}
	if err := installConfigAndWasm(stageDir, vr.Manifest); err != nil {
		return undo(err)
	}

	st.Phase = PhaseMigrating
	_ = SaveState(st)
	// Round 2: only reversible (already refused irreversible at verify).
	for _, step := range vr.Manifest.Migrations {
		if !step.Reversible {
			return undo(fmt.Errorf("update: refuse irreversible migration %q", step.Name))
		}
		// Idempotent ensures are no-ops here; real runners land with later trains.
	}
	_ = opts.SkipAgentApply // agent never applied

	// Atomic release.env ONLY after images loaded and config staged.
	st.Phase = PhaseWritingRelease
	_ = SaveState(st)
	if err := writeReleaseEnvAtomic(vr.Manifest); err != nil {
		return undo(err)
	}
	// W9 UPDATE-ARGV: the stored compose argv, rebuilt with the builder just installed (the old
	// line is in the rollback point).
	_, err = RebuildCommunityArgv(stackenv.RuntimeEnvPath(), InstallRoot())
	if err != nil {
		return undo(err)
	}

	task.SetStep(3, "task.now.updateRestart", &Measure{Unit: "services", Done: 0, Total: nil})
	_ = WriteTask(task)
	st.Phase = PhaseRestarting
	_ = SaveState(st)
	if deps.StackRestart != nil {
		if err := deps.StackRestart(); err != nil {
			_, restored, rbErr := rollbackFrom(RollbackOptions{StartedBy: "auto", Deps: deps, Reason: "restart_failed", HoldLock: true}, rollbackPointName)
			t, e := failApply(task, st, err)
			nextAfterAutoRollback(task, err.Error(), pointVersion, restored, rbErr)
			return t, e
		}
	}

	task.SetStep(4, "task.now.updateHealth", nil)
	_ = WriteTask(task)
	st.Phase = PhaseHealthWait
	_ = SaveState(st)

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
		// Offer the version this run's rollback point keeps (what the automatic rollback restores)
		// while it runs; once it ended, the task says what happened (nextAfterAutoRollback).
		task.FailOfferRollback("health not green within wait window; starting automatic rollback", pointVersion)
		_ = WriteTask(task)
		_, restored, rbErr := rollbackFrom(RollbackOptions{StartedBy: "auto", Deps: deps, Reason: "health_timeout", HoldLock: true}, rollbackPointName)
		nextAfterAutoRollback(task, "health not green within wait window", pointVersion, restored, rbErr)
		if rbErr != nil {
			st.Phase = PhaseFailed
			st.Error = rbErr.Error()
			_ = SaveState(st)
			return task, fmt.Errorf("update: health timeout and rollback failed: %w", rbErr)
		}
		st.Phase = PhaseFailed
		st.Error = "health_timeout"
		_ = SaveState(st)
		return task, fmt.Errorf("update: health not green within %d minutes; rolled back", HealthWaitSeconds/60)
	}

	// Persist health_ok before PhaseDone so a crash after health success does not
	// boot-recover-rollback a good update (P2). health_ok is also what lets a cut promotion of the
	// rollback point be finished from disk (settleSlots).
	// W9 item 7 round 2 (Q-UNITS): the host units the update installed with new bytes, and when
	// each applies: UnitAppliesNow (the stack and the host firewall, restarted by the update) or
	// UnitAppliesNextStartOrReboot ("next_start_or_reboot": the refresh restarts no other unit).
	unitsChanged := []UnitChange{}
	if deps.UnitsChanged != nil {
		unitsChanged = append(unitsChanged, deps.UnitsChanged()...)
	}
	if res, ok := task.Result.(map[string]any); ok {
		res["units_changed"] = unitsChanged
		// W9 item 7 rebase round, B: the refresh's notes, when it has any.
		if deps.Notes != nil {
			if notes := deps.Notes(); len(notes) > 0 {
				res["notes"] = notes
			}
		}
	}
	st.Phase = PhaseHealthOK
	st.LastAppliedVersion = vr.Manifest.ReleaseVersion
	st.LastAppliedSHA256 = vr.ManifestSHA256
	st.PreviousVersion = installed
	st.Error = ""
	_ = SaveState(st)

	if err := promoteRollbackPoint(); err != nil {
		// The update is in and healthy; the point stays the rollback target (status names it) and
		// the promotion is finished by the next locked update action or update-boot-recover.
		st.Error = "keeping the rollback point as previous/ did not finish: " + err.Error()
		_ = SaveState(st)
		task.Done()
		_ = WriteTask(task)
		return task, nil
	}
	st.Phase = PhaseDone
	_ = SaveState(st)
	task.Done()
	_ = WriteTask(task)
	return task, nil
}

// nextAfterAutoRollback sets what the failed update's task tells the operator once its automatic
// rollback ended. Only a point that is still pending (its bytes not back) is offered as a
// rollback; once restored, its version is the installed one and a rollback to it would do
// nothing: update.autoRolledBack[Unknown] when the rollback finished healthy, else
// update.refuseHealth (the restart or health check of the rollback failed).
func nextAfterAutoRollback(task *Task, detail, pointVersion string, restored bool, rbErr error) {
	switch {
	case !restored:
		if rbErr != nil {
			detail += "; automatic rollback: " + rbErr.Error()
		}
		task.FailOfferRollback(detail, pointVersion)
	case rbErr != nil:
		task.Fail(detail+"; automatic rollback: "+rbErr.Error(), "update.refuseHealth")
	default:
		task.Fail(detail+"; rolled back automatically", "update.autoRolledBack")
		if pointVersion == "" {
			task.Error.Next = &I18n{Key: "update.autoRolledBackUnknown", Params: map[string]any{}}
		} else {
			task.Error.Next.Params["previous_version"] = pointVersion
		}
	}
	_ = WriteTask(task)
}

// refuseUnsettled tidies the rollback slots under the lock (settleSlots) and refuses a new apply
// while an earlier run is not finished: a pending rollback point (restore it first: a manual
// rollback or update-boot-recover), a cut rollback, or a run cut after a live change that left no
// point. Only a task record is written; state.json and the uploaded file stay.
func refuseUnsettled(startedBy string, st *State) (*Task, error) {
	pending, err := settleSlots(st)
	if err != nil {
		return earlyRefuseTask(startedBy, fmt.Errorf("update: rollback slots: %w", err))
	}
	var refuse error
	switch {
	case pending:
		version, _, _ := slotRelease(rollbackPointName)
		err := fmt.Errorf("update: an earlier update left a rollback point that was not put back (phase %s); roll back first, nothing was changed", st.Phase)
		task := NewUpdateTask(startedBy, 0, 0)
		task.FailOfferRollback(err.Error(), version)
		_ = WriteTask(task)
		return task, err
	case st.Phase == PhaseRollingBack:
		refuse = fmt.Errorf("update: a rollback did not finish; run it again (update-boot-recover or amastan update rollback), nothing was changed")
	case liveChangePhases[st.Phase]:
		refuse = fmt.Errorf("update: an earlier update was cut in phase %s and left no rollback point; check the appliance at the console, nothing was changed", st.Phase)
	}
	if refuse != nil {
		return earlyRefuseTask(startedBy, refuse)
	}
	return nil, nil
}

func refuseKey(err error) string {
	if re, ok := err.(*RefuseError); ok && re.Key != "" {
		return re.Key
	}
	return "update.refuseHealth"
}

// earlyRefuseTask records a failed host task under TasksDir only — never creates
// files under the update root (verify-before-write).
func earlyRefuseTask(startedBy string, err error) (*Task, error) {
	task := NewUpdateTask(startedBy, 0, 0)
	task.Fail(err.Error(), refuseKey(err))
	_ = WriteTask(task)
	return task, err
}

func failApply(task *Task, st *State, err error) (*Task, error) {
	task.Fail(err.Error(), refuseKey(err))
	_ = WriteTask(task)
	st.Phase = PhaseFailed
	st.Error = err.Error()
	_ = SaveState(st)
	return task, err
}

// installConfigAndWasm installs the manifest's config_paths and Wasm under the install root
// (installTargets). Every staged payload is opened first (a missing one refuses before the install
// root is touched); each is then written to a temp file beside its target, and only when all are
// ready are they renamed into place. Directories are opened, and made when missing, without
// following a symlink (internal/safefs); a rename replaces a link at the target, never follows it.
// The rollback point (taken before) restores what a later failure leaves.
func installConfigAndWasm(stageDir string, m *Manifest) error {
	targets, err := installTargets(m)
	if err != nil || len(targets) == 0 {
		return err
	}
	srcs := make([]*os.File, 0, len(targets))
	defer func() {
		for _, f := range srcs {
			_ = f.Close()
		}
	}()
	for _, tg := range targets {
		f, err := openUntrustedUnder(stageDir, tg.SrcRel)
		if err != nil {
			return fmt.Errorf("update: staged %s %s: %w", tg.Kind, tg.Name, err)
		}
		srcs = append(srcs, f)
	}

	// W9 item 7 round 2 (Q-MODE): each file gets the mode a fresh image gives its path, and each
	// directory the update makes its own (the manifest's config_modes; a missing one refuses before
	// anything is written). An existing file keeps its owner; a new one is root:root.
	modes := make([]uint32, len(targets))
	for i, tg := range targets {
		if modes[i], err = m.installMode(tg.Rel); err != nil {
			return err
		}
		for _, d := range dirChain(path.Dir(tg.Rel)) {
			if _, err := m.installMode(d + "/"); err != nil {
				return err
			}
		}
	}

	destRoot := InstallRoot()
	if err := os.MkdirAll(destRoot, 0o755); err != nil {
		return err
	}
	rootFd, err := safefs.OpenDir(destRoot)
	if err != nil {
		return fmt.Errorf("update: install root %s: %w", InstallRootLogical, err)
	}
	defer unix.Close(rootFd)

	type ready struct {
		dirFd     int
		tmp, leaf string
		label     string
	}
	var items []ready
	renamed := 0
	defer func() {
		for i, it := range items {
			if i >= renamed {
				_ = unix.Unlinkat(it.dirFd, it.tmp, 0)
			}
			_ = unix.Close(it.dirFd)
		}
	}()
	for i, tg := range targets {
		label := tg.Kind + " " + tg.Name
		dirFd, err := mkdirChainAt(rootFd, path.Dir(tg.Rel), m)
		if err != nil {
			return fmt.Errorf("update: %s: %w", label, err)
		}
		uid, gid := 0, 0 // a new file: root:root
		if st, err := safefs.Lstat(dirFd, path.Base(tg.Rel)); err == nil {
			uid, gid = int(st.Uid), int(st.Gid) // the file it replaces keeps its owner
		} else if !errors.Is(err, unix.ENOENT) {
			_ = unix.Close(dirFd)
			return fmt.Errorf("update: %s: %w", label, err)
		}
		tmp, err := safefs.CreateTempAt(dirFd, path.Base(tg.Rel), srcs[i], modes[i])
		if err != nil {
			_ = unix.Close(dirFd)
			return fmt.Errorf("update: %s: %w", label, err)
		}
		items = append(items, ready{dirFd: dirFd, tmp: tmp, leaf: path.Base(tg.Rel), label: label})
		if os.Geteuid() == 0 {
			if err := unix.Fchownat(dirFd, tmp, uid, gid, unix.AT_SYMLINK_NOFOLLOW); err != nil {
				return fmt.Errorf("update: %s: owner %d:%d: %w", label, uid, gid, err)
			}
			// chown clears set-id bits only; the mode is set again so it is exactly the image's.
			if err := unix.Fchmodat(dirFd, tmp, modes[i], 0); err != nil {
				return fmt.Errorf("update: %s: mode: %w", label, err)
			}
		}
	}
	for _, it := range items {
		if err := unix.Renameat(it.dirFd, it.tmp, it.dirFd, it.leaf); err != nil {
			return fmt.Errorf("update: %s: %w", it.label, err)
		}
		renamed++
	}
	return nil
}

// mkdirChainAt opens dir under rootFd, making each missing directory with its config_modes mode
// (safefs: no symlink followed, the mode set with fchmod).
func mkdirChainAt(rootFd int, dir string, m *Manifest) (int, error) {
	fd, err := unix.Dup(rootFd)
	if err != nil {
		return -1, err
	}
	for _, d := range dirChain(dir) {
		mode, err := m.installMode(d + "/")
		if err != nil {
			_ = unix.Close(fd)
			return -1, err
		}
		next, _, err := safefs.MkdirAllAt(fd, path.Base(d), mode)
		_ = unix.Close(fd)
		if err != nil {
			return -1, err
		}
		fd = next
	}
	return fd, nil
}

// writeReleaseEnvAtomic sets AMASTAN_PRODUCT_IMAGE_TAG and AMASTAN_RELEASE_VERSION in release.env, then
// the bundle's Goblin image pins Apply read from it (m.goblinPins, bundleGoblinPins: W9 Goblin pins),
// and keeps every other line (comments, keys the update does not own) as it is. A missing or
// unreadable release.env refuses: writing only these keys would drop the rest of the file.
func writeReleaseEnvAtomic(m *Manifest) error {
	if m == nil {
		return fmt.Errorf("update: release.env: manifest missing")
	}
	tag := strings.TrimSpace(m.GitRef)
	ver := strings.TrimSpace(m.ReleaseVersion)
	if tag == "" || ver == "" || strings.ContainsAny(tag+ver, "\r\n\t =#") {
		return fmt.Errorf("update: release.env: unusable git_ref %q or release_version %q", m.GitRef, m.ReleaseVersion)
	}
	path := stackenv.ReleaseEnvPath()
	raw, err := readUntrustedFile(path, maxReleaseEnvBytes)
	if err != nil {
		return fmt.Errorf("update: read %s before rewrite (its other keys must be kept): %w", path, err)
	}
	body := mergeReleaseEnv(string(raw), append([][2]string{
		{"AMASTAN_PRODUCT_IMAGE_TAG", tag},
		{"AMASTAN_RELEASE_VERSION", ver},
	}, m.goblinPins...))
	return atomicWrite(path, []byte(body), 0o644)
}

// mergeReleaseEnv replaces the first KEY=... line of each key in set (dropping later duplicates),
// appends keys that were absent, and keeps every other line unchanged.
func mergeReleaseEnv(old string, set [][2]string) string {
	want := make(map[string]string, len(set))
	for _, kv := range set {
		want[kv[0]] = kv[1]
	}
	done := map[string]bool{}
	lines := strings.Split(old, "\n")
	if n := len(lines); n > 0 && lines[n-1] == "" {
		lines = lines[:n-1]
	}
	out := make([]string, 0, len(lines)+len(set))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			if k, _, ok := strings.Cut(trimmed, "="); ok {
				k = strings.TrimSpace(k)
				if v, replace := want[k]; replace {
					if !done[k] {
						out = append(out, k+"="+v)
						done[k] = true
					}
					continue
				}
			}
		}
		out = append(out, line)
	}
	for _, kv := range set {
		if !done[kv[0]] {
			out = append(out, kv[0]+"="+kv[1])
		}
	}
	return strings.Join(out, "\n") + "\n"
}

// samePath reports whether two paths name the same filesystem location.
func samePath(a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if ca == cb {
		return true
	}
	ra, err1 := filepath.EvalSymlinks(ca)
	rb, err2 := filepath.EvalSymlinks(cb)
	if err1 == nil && err2 == nil && ra == rb {
		return true
	}
	return false
}

// stageManifestMembers copies only paths listed in m.Members into dst.
// The destination directory is created mode 0700 (root-owned when euid==0).
// A listed member that is missing refuses; unlisted source files are not copied.
// Each member is opened with O_NOFOLLOW; hash and copy use the same fd.
func stageManifestMembers(src, dst string, m *Manifest) error {
	if m == nil || m.Members == nil {
		return fmt.Errorf("update: cannot stage without members")
	}
	// Never delete when source and destination are the same tree (API src==dst).
	if samePath(src, dst) {
		return hardenStagingDir(dst)
	}
	if err := os.RemoveAll(dst); err != nil {
		return err
	}
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dst, 0o700); err != nil {
		return err
	}
	for rel, want := range m.Members {
		rel = filepath.Clean(rel)
		if strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
			return fmt.Errorf("update: bad member path %q", rel)
		}
		to := filepath.Join(dst, rel)
		if err := hashAndCopyMember(src, rel, to, want); err != nil {
			return err
		}
	}
	return hardenStagingDir(dst)
}

// hashAndCopyMember opens an untrusted member under srcRoot with
// openat2 RESOLVE_NO_SYMLINKS (or Lstat walk) + O_NOFOLLOW|O_NONBLOCK, requires
// a regular file on the opened fd, hashes and copies from that same fd (no
// hash-then-reopen), and refuses on digest mismatch.
func hashAndCopyMember(srcRoot, rel, to, wantHex string) error {
	in, err := openUntrustedUnder(srcRoot, rel)
	if err != nil {
		return fmt.Errorf("update: listed member %s: %w", rel, err)
	}
	defer in.Close()

	h := sha256.New()
	if _, err := io.Copy(h, in); err != nil {
		return fmt.Errorf("update: member %s: %w", rel, err)
	}
	got := hex.EncodeToString(h.Sum(nil))
	want := strings.TrimPrefix(strings.TrimSpace(wantHex), "sha256:")
	if !strings.EqualFold(got, want) {
		return fmt.Errorf("update: member digest mismatch for %s", rel)
	}
	if _, err := in.Seek(0, io.SeekStart); err != nil {
		return fmt.Errorf("update: member %s rewind: %w", rel, err)
	}
	if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
		return err
	}
	outFd, err := unix.Open(to, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o640)
	if err != nil {
		return err
	}
	out := os.NewFile(uintptr(outFd), to)
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(to)
		return err
	}
	return out.Close()
}

func hardenStagingDir(dir string) error {
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	return hardenStagingOwnership(dir)
}

func hardenStagingOwnership(dir string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	return os.Chown(dir, 0, 0)
}

// reverifyStagedOrWipe re-checks staged members, SBOM, and agent identity.
// On mismatch it removes the staging tree and returns the error so nothing is
// applied (must run before the first DockerLoad).
func reverifyStagedOrWipe(stageDir string, m *Manifest) error {
	wipe := func(err error) error {
		_ = os.RemoveAll(stageDir)
		return fmt.Errorf("update: staged re-verify failed (nothing applied): %w", err)
	}
	if err := VerifyMemberDigests(stageDir, m); err != nil {
		return wipe(err)
	}
	if err := VerifySBOM(stageDir, m); err != nil {
		return wipe(err)
	}
	if err := VerifyAgentPackage(stageDir, m); err != nil {
		return wipe(err)
	}
	return nil
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// StageBundleAfterVerify copies only signed members into IncomingDir when the
// source is outside the update root. When src is already the destination (or
// the same tree), it is a no-op and never deletes. Callers must have verified
// first and checked free space.
func StageBundleAfterVerify(src string, m *Manifest) (dest string, err error) {
	abs, err := filepath.Abs(src)
	if err != nil {
		return "", err
	}
	if err := EnsureLayout(); err != nil {
		return "", err
	}
	dest = filepath.Join(IncomingDir(), filepath.Base(abs))
	if samePath(abs, dest) {
		return dest, nil
	}
	// Also skip when abs is already under IncomingDir (API upload shape).
	inc := IncomingDir()
	if abs == inc || strings.HasPrefix(abs, inc+string(os.PathSeparator)) {
		return abs, nil
	}
	if err := stageManifestMembers(abs, dest, m); err != nil {
		return "", err
	}
	// The CLI hands this copy to amastan-priv, whose Apply verifies the bundle again from it, so the
	// manifest and its signature travel with the signed members (proof35 DRILL-UPDATE: only the
	// members were copied and Apply could not open incoming/<name>/manifest.json). Read without
	// following a symlink and size-capped; a swapped file fails that second verification.
	for _, name := range []string{"manifest.json", "manifest.json.sig"} {
		if err := copyUntrustedFile(abs, name, filepath.Join(dest, name), maxBundleControlFileBytes); err != nil {
			_ = removeStagedCopy(dest)
			return "", err
		}
	}
	return dest, nil
}

// maxBundleControlFileBytes caps manifest.json and manifest.json.sig copied into incoming/.
const maxBundleControlFileBytes = 8 << 20

// copyUntrustedFile copies srcRoot/rel to to (O_EXCL|O_NOFOLLOW, 0640) from one opened fd that is a
// regular file (openUntrustedUnder), refusing anything larger than max bytes.
func copyUntrustedFile(srcRoot, rel, to string, max int64) error {
	in, err := openUntrustedUnder(srcRoot, rel)
	if err != nil {
		return fmt.Errorf("update: %s: %w", rel, err)
	}
	defer in.Close()
	outFd, err := unix.Open(to, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0o640)
	if err != nil {
		return err
	}
	out := os.NewFile(uintptr(outFd), to)
	n, err := io.Copy(out, io.LimitReader(in, max+1))
	if err == nil && n > max {
		err = fmt.Errorf("update: %s is larger than %d bytes", rel, max)
	}
	if err == nil {
		err = out.Sync()
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(to)
	}
	return err
}

// removeStagedCopy removes a partial incoming/<name> copy this call made (never the source).
func removeStagedCopy(dest string) error {
	parent, name := filepath.Split(filepath.Clean(dest))
	return safefs.RemoveDirBeneath(filepath.Clean(parent), name)
}

// CountBytesUnderUpdateRoot sums regular-file sizes under the update root
// (tests: tampered refuse must leave zero content bytes).
func CountBytesUnderUpdateRoot() (int64, error) {
	root := Root()
	var total int64
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if info.Mode().IsRegular() {
			total += info.Size()
		}
		return nil
	})
	return total, err
}
