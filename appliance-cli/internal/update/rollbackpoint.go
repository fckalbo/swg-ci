package update

// Rollback slots (W4-U rollback correctness, CTO 2026-12).
//
// Two slots live under the update root, each a root-only directory that holds release.env (the
// image tag and release version to go back to) and the install-root files the update overwrote or
// created (point.json + files/, rollbackfiles.go):
//
//   previous/        what a manual rollback restores: the appliance as it was before the last
//                    update that finished healthy. Only a successful apply changes it. A failed or
//                    refused apply leaves it as it was, and so does a rollback (after a rollback
//                    from previous/ it records the version now running: status then offers no
//                    rollback, see rollbackAvailable).
//   rollback-point/  this run's own rollback point: taken under the update lock, after verify,
//                    pre-checks and staging, and before anything live changes; written to
//                    rollback-point.tmp/ and renamed into place only when complete. Its lifecycle:
//                      - apply healthy: promoted to previous/ (phase health_ok is saved first; then
//                        previous/ -> previous.old/, rollback-point/ -> previous/, previous.old/
//                        removed: each step a rename, so a cut promotion is finished from what is
//                        on disk by the next locked update action or by update-boot-recover);
//                      - apply fails before anything live changed: removed;
//                      - apply fails after that (config, release.env, restart, health): restored
//                        by the run itself, then removed;
//                      - restoring it failed, or the run was cut (power loss): kept and "pending".
//                        A manual rollback and update-boot-recover restore it (never previous/), a
//                        new apply is refused until then, and status names its version.
//                    Once its bytes are back in place the point is removed, whatever the restart
//                    and the health wait then say (the bytes it holds are then the live ones).
//
// state.json's phase says whether a rollback-point/ still on disk is needed: after an operation
// that ended (done, idle, verified) it is a leftover whose removal was cut, and it is removed under
// the lock. Every removal and rename here is done on directory fds opened without following a
// symlink (internal/safefs).

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/safefs"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
	"golang.org/x/sys/unix"
)

const (
	previousName         = "previous"
	previousOldName      = "previous.old"
	rollbackPointName    = "rollback-point"
	rollbackPointTmpName = "rollback-point.tmp"
	slotReleaseEnvName   = "release.env"
)

// endedPhases: the last update or rollback ended; a rollback-point/ left on disk is not needed.
var endedPhases = map[string]bool{
	"":            true,
	PhaseIdle:     true,
	PhaseVerified: true,
	PhaseDone:     true,
}

// liveChangePhases: from here on an apply has changed live files (config, Wasm, release.env) or
// restarted the stack. An apply cut in an earlier phase changed nothing live.
var liveChangePhases = map[string]bool{
	PhaseInstallingConfig: true,
	PhaseMigrating:        true,
	PhaseWritingRelease:   true,
	PhaseRestarting:       true,
	PhaseHealthWait:       true,
}

// RollbackPointDir is this run's rollback point (see the file comment).
func RollbackPointDir() string { return filepath.Join(Root(), rollbackPointName) }

// slotPresent reports whether name exists directly under the update root (any kind of entry: a
// symlink counts, and is then refused when read).
func slotPresent(name string) (bool, error) {
	fd, err := safefs.OpenDir(Root())
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer unix.Close(fd)
	_, err = safefs.Lstat(fd, name)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	return err == nil, err
}

// pointPending: a rollback-point/ on disk is still needed in this state (the run that took it was
// cut, or restoring it failed). health_ok is not pending: health passed and the point is being
// promoted (settleSlots finishes that).
func pointPending(st *State) bool {
	return st != nil && !endedPhases[st.Phase] && st.Phase != PhaseHealthOK
}

// UnfinishedRun reports whether st (with what is on disk) records an update or rollback that has
// not finished: any phase but an ended or failed one, or a failed one whose rollback point is still
// pending. Recording a verify-only result over such a state would hide what is left to recover.
func UnfinishedRun(st *State) (bool, error) {
	if st == nil || endedPhases[st.Phase] {
		return false, nil
	}
	if st.Phase != PhaseFailed {
		return true, nil
	}
	return slotPresent(rollbackPointName)
}

// rollbackSourceFor is the slot a manual rollback restores in state st, read-only (status): a
// pending rollback point, or the point of a promotion that health_ok has not finished (the same
// bytes previous/ is about to hold), else previous/.
func rollbackSourceFor(st *State) (string, error) {
	has, err := slotPresent(rollbackPointName)
	if err != nil {
		return "", err
	}
	if has && (pointPending(st) || (st != nil && st.Phase == PhaseHealthOK)) {
		return rollbackPointName, nil
	}
	return previousName, nil
}

// readSlotReleaseEnv reads <update root>/<slot>/release.env once, without following a symlink in
// any component, size-capped.
func readSlotReleaseEnv(slot string) ([]byte, error) {
	return readCappedUnder(Root(), slot+"/"+slotReleaseEnvName, maxReleaseEnvBytes)
}

func readCappedUnder(root, rel string, max int64) ([]byte, error) {
	f, err := openUntrustedUnder(root, rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > max {
		return nil, fmt.Errorf("update: %s is larger than %d bytes", rel, max)
	}
	return raw, nil
}

// takeRollbackPoint keeps what this run's automatic rollback restores, before anything live
// changes: the live release.env and every install-root file the manifest's update will write or
// create (rollbackfiles.go). It is written to rollback-point.tmp/ (0700, files 0600, fsync'd) and
// renamed to rollback-point/ only when complete; it returns the release version that release.env
// records ("" when none parses). The caller holds the lock and has settled the slots (a
// rollback-point/ already there is refused, never overwritten).
func takeRollbackPoint(m *Manifest, taskID, manifestSHA string) (version string, err error) {
	targets, err := installTargets(m)
	if err != nil {
		return "", err
	}
	root := Root()
	if err := safefs.RemoveBeneath(root, rollbackPointTmpName); err != nil {
		return "", err
	}
	rootFd, err := safefs.OpenDir(root)
	if err != nil {
		return "", err
	}
	defer unix.Close(rootFd)
	if _, err := safefs.Lstat(rootFd, rollbackPointName); err == nil {
		return "", fmt.Errorf("update: a rollback point is already kept under %s; refusing to replace it", root)
	} else if !errors.Is(err, unix.ENOENT) {
		return "", err
	}
	defer func() {
		if err != nil {
			_ = safefs.RemoveBeneath(root, rollbackPointTmpName)
		}
	}()

	// release.env is required: Apply already read the installed version from it, and the rollback
	// must be able to put back exactly these bytes (the Goblin image pins included).
	relEnv, err := readUntrustedFile(stackenv.ReleaseEnvPath(), maxReleaseEnvBytes)
	if err != nil {
		return "", fmt.Errorf("update: read %s for the rollback point: %w", stackenv.ReleaseEnvPath(), err)
	}
	tmpFd, err := makeRootOnlyDir(rootFd, rollbackPointTmpName)
	if err != nil {
		return "", err
	}
	defer unix.Close(tmpFd)
	if _, err := safefs.CreateFileAt(tmpFd, slotReleaseEnvName, bytes.NewReader(relEnv), 0o600); err != nil {
		return "", err
	}
	pm, err := snapshotInstallFiles(tmpFd, targets)
	if err != nil {
		return "", err
	}
	pm.TaskID = taskID
	pm.ForManifest = manifestSHA
	// W9 UPDATE-ARGV: the stored compose line goes into the point before it is sealed.
	if pm.RuntimeArgv, err = readRuntimeArgv(stackenv.RuntimeEnvPath()); err != nil {
		return "", err
	}
	if err := writePointManifest(tmpFd, pm); err != nil {
		return "", err
	}
	if err := unix.Fsync(tmpFd); err != nil {
		return "", err
	}
	if err := unix.Renameat(rootFd, rollbackPointTmpName, rootFd, rollbackPointName); err != nil {
		return "", err
	}
	if err := unix.Fsync(rootFd); err != nil {
		return "", err
	}
	return releaseVersionInEnv(relEnv), nil
}

// makeRootOnlyDir creates name in dirFd mode 0700 (owner 0:0 when run as root) and opens it.
func makeRootOnlyDir(dirFd int, name string) (int, error) {
	if err := unix.Mkdirat(dirFd, name, 0o700); err != nil {
		return -1, err
	}
	fd, err := unix.Openat(dirFd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	if err := unix.Fchmod(fd, 0o700); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	if os.Geteuid() == 0 {
		if err := unix.Fchown(fd, 0, 0); err != nil {
			_ = unix.Close(fd)
			return -1, err
		}
	}
	return fd, nil
}

// discardRollbackPoint removes rollback-point/ (and an incomplete rollback-point.tmp/). Cleanup
// only: a leftover is removed by the next settleSlots.
func discardRollbackPoint() {
	for _, name := range []string{rollbackPointName, rollbackPointTmpName} {
		if err := safefs.RemoveBeneath(Root(), name); err != nil {
			cleanupf("%s: %v", name, err)
		}
	}
}

// promoteRollbackPoint makes rollback-point/ the kept slot: previous/ -> previous.old/,
// rollback-point/ -> previous/, previous.old/ removed. Run only once health passed (phase
// health_ok saved). Each step is a rename on the update root's fd, so a cut promotion is finished
// by running this again: it works from whatever the cut left (no previous/ yet, previous.old/
// still there, or the point already in place).
func promoteRollbackPoint() error {
	root := Root()
	rootFd, err := safefs.OpenDir(root)
	if err != nil {
		return err
	}
	defer unix.Close(rootFd)
	if _, err := safefs.Lstat(rootFd, rollbackPointName); err == nil {
		if _, err := safefs.Lstat(rootFd, previousName); err == nil {
			// previous/ is the slot being replaced; a previous.old/ beside it is a leftover.
			if err := safefs.RemoveBeneath(root, previousOldName); err != nil {
				return err
			}
			if err := unix.Renameat(rootFd, previousName, rootFd, previousOldName); err != nil {
				return fmt.Errorf("update: set the kept slot aside: %w", err)
			}
		} else if !errors.Is(err, unix.ENOENT) {
			return err
		}
		if err := unix.Renameat(rootFd, rollbackPointName, rootFd, previousName); err != nil {
			return fmt.Errorf("update: keep the rollback point as previous/: %w", err)
		}
		if err := unix.Fsync(rootFd); err != nil {
			return err
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return err
	}
	return safefs.RemoveBeneath(root, previousOldName)
}

// settleSlots tidies the slots under the lock before an update action and reports whether a
// rollback point is pending:
//   - rollback-point.tmp/ (a point cut before it was complete; nothing live had changed) goes;
//   - health_ok: the promotion of the point is finished and the phase set to done;
//   - previous.old/ outside a promotion is put back as previous/ when that is missing, else removed;
//   - a rollback-point/ after an operation that ended is a leftover and goes; any other phase
//     keeps it (pending).
func settleSlots(st *State) (pending bool, err error) {
	root := Root()
	if err := safefs.RemoveBeneath(root, rollbackPointTmpName); err != nil {
		return false, err
	}
	if st.Phase == PhaseHealthOK {
		if err := promoteRollbackPoint(); err != nil {
			return false, err
		}
		st.Phase = PhaseDone
		st.Error = ""
		return false, SaveState(st)
	}
	hasOld, err := slotPresent(previousOldName)
	if err != nil {
		return false, err
	}
	if hasOld {
		hasPrev, err := slotPresent(previousName)
		if err != nil {
			return false, err
		}
		if hasPrev {
			err = safefs.RemoveBeneath(root, previousOldName)
		} else {
			err = renameUnderRoot(previousOldName, previousName)
		}
		if err != nil {
			return false, err
		}
	}
	has, err := slotPresent(rollbackPointName)
	if err != nil || !has {
		return false, err
	}
	if pointPending(st) {
		return true, nil
	}
	return false, safefs.RemoveBeneath(root, rollbackPointName)
}

func renameUnderRoot(from, to string) error {
	rootFd, err := safefs.OpenDir(Root())
	if err != nil {
		return err
	}
	defer unix.Close(rootFd)
	if err := unix.Renameat(rootFd, from, rootFd, to); err != nil {
		return err
	}
	return unix.Fsync(rootFd)
}

// restoreSlot puts the slot's bytes back in place: the install-root files it keeps (rollbackfiles.go:
// written back, files the update created removed), the host files its refresh recorded
// (hostfiles.go), then release.env last (atomic rename), so a
// restored release.env means everything before it is back. It returns the version that
// release.env records ("" when none parses).
func restoreSlot(slot string) (string, error) {
	body, err := readSlotReleaseEnv(slot)
	if err != nil {
		return "", fmt.Errorf("update: read the %s slot: %w", slot, err)
	}
	pm, err := readPointManifest(slot)
	if err != nil {
		return "", err
	}
	if pm != nil {
		if err := restoreInstallFiles(slot, pm); err != nil {
			return "", err
		}
	} else {
		cleanupf("the %s slot keeps no install-root files (kept before files were); only release.env is restored", slot)
	}
	// W9 item 7 round 3 (Q-ROLLBACK-NEW-SOURCE): the host files the update's refresh changed, as
	// they were (hostfiles.go); amastan-priv's rollback restart reloads systemd.
	if err := restoreHostFiles(filepath.Join(Root(), slot)); err != nil {
		return "", err
	}
	if err := atomicWrite(stackenv.ReleaseEnvPath(), body, 0o644); err != nil {
		return "", err
	}
	return releaseVersionInEnv(body), nil
}
