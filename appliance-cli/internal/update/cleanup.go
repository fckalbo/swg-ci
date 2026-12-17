package update

// W4-U r3 follow-up 4: an update leaves no copies behind. The update root keeps state.json, the
// lock and the rollback slots (rollbackpoint.go: previous/, and a run's rollback-point/ with its
// rollback-point.tmp/ and previous.old/ transients, managed there and never by this file);
// everything else the feature makes there is a working copy:
//
//   - upload/<32 hex>  the Admin UI's update file (amastan-agent writes it);
//   - incoming/<name>  the copy `amastan update apply PATH` makes of a bundle outside the root;
//   - staging/<hex>    Apply's verified copy of the signed members.
//
// Apply removes its staging copy on every exit and, once it ran under the lock (done, failed or
// rolled back), the upload/incoming slot it ran from. A run refused before the lock (pre-check:
// backup, health, licence, disk) keeps the uploaded file so the operator can fix the cause and
// install again; amastan-agent removes upload and incoming slots nobody used for a day. Staging
// left by an interrupted run is swept at the next Apply and at the end of a rollback. The rollback
// slots are never touched here. Removal never follows a symlink (internal/safefs).
//
// Apply and `amastan update apply` hold the intent lock (priv.UpdateIntentLock, in /run) shared
// from their first step, before the update lock: amastan-agent removes upload/incoming slots only
// while it holds that lock exclusively, so it never removes the slot of an update still checking
// its file.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/safefs"
)

var (
	// stageIDRe: Apply names staging/<id> after the manifest SHA-256 (first 12 hex digits).
	stageIDRe = regexp.MustCompile(`^[0-9a-f]{1,64}$`)
	// UploadIDRe: amastan-agent names upload/<id> with 16 random bytes in hex.
	UploadIDRe = regexp.MustCompile(`^[a-f0-9]{32}$`)
	// IncomingNameRe: the CLI copies a bundle to incoming/<base name of its folder>; the priv
	// grammar allows only these characters under the update root. No leading dot: never "."
	// or "..", every match is a safefs.ValidName.
	IncomingNameRe = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._+-]{0,254}$`)
)

// intentWait bounds how long an update waits for amastan-agent to finish removing old update
// files (it holds the intent lock exclusively only while it removes).
const intentWait = 5 * time.Minute

// IntentLockPath is priv.UpdateIntentLock under the live root.
func IntentLockPath() string { return priv.PathInRoot(priv.UpdateIntentLock) }

// HoldIntent takes the update intent lock shared and returns its release. An update holds it from
// its first step to its end, so amastan-agent (which takes it exclusively while it removes update
// files) never removes the slot the update reads, also before the update lock is taken. A lock
// that cannot be opened or taken refuses the update (fail closed).
func HoldIntent() (release func(), err error) {
	l, err := safefs.OpenLock(IntentLockPath())
	if err != nil {
		return nil, &RefuseError{Key: "update.refuseHealth", Msg: fmt.Sprintf("update: cannot take the update intent lock: %v", err)}
	}
	if err := l.Shared(intentWait); err != nil {
		_ = l.Close()
		return nil, &RefuseError{Key: "update.refuseHealth", Msg: fmt.Sprintf("update: old update files are being removed; try again (%v)", err)}
	}
	return func() { _ = l.Close() }, nil
}

// UploadDir holds the Admin UI's update files (amastan-agent: upload/<32 hex>).
func UploadDir() string { return filepath.Join(Root(), "upload") }

// cleanupf reports a cleanup that could not finish (amastan-priv's stderr: the transient unit's
// journal). Cleanup never changes the result of an update or a rollback.
func cleanupf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "update cleanup: "+format+"\n", args...)
}

// removeStagingCopy removes staging/<id>.
func removeStagingCopy(id string) {
	if err := safefs.RemoveDirBeneath(StagingDir(), id); err != nil {
		cleanupf("staging %s: %v", id, err)
	}
}

// sweepStaging removes staging copies an interrupted run left (only real directories named like
// a stage id), except the one holding keep (a bundle an operator ran from inside staging/).
func sweepStaging(keep string) {
	names, err := listRealDirs(StagingDir())
	if err != nil {
		cleanupf("staging: %v", err)
		return
	}
	keep = filepath.Clean(keep)
	for _, name := range names {
		if !stageIDRe.MatchString(name) {
			continue
		}
		dir := filepath.Join(StagingDir(), name)
		if keep == dir || strings.HasPrefix(keep, dir+string(os.PathSeparator)) {
			continue
		}
		if err := safefs.RemoveDirBeneath(StagingDir(), name); err != nil {
			cleanupf("staging %s: %v", name, err)
		}
	}
}

// removeBundleSlot removes the bundle Apply ran from when it is a slot this feature made:
// upload/<32 hex> or incoming/<name> directly under the update root. An operator's own folder
// (anywhere else) stays.
func removeBundleSlot(bundleDir string) {
	parent, name := filepath.Split(filepath.Clean(bundleDir))
	parent = filepath.Clean(parent)
	switch {
	case parent == UploadDir() && UploadIDRe.MatchString(name):
	case parent == IncomingDir() && IncomingNameRe.MatchString(name) && safefs.ValidName(name):
	default:
		return
	}
	if err := safefs.RemoveDirBeneath(parent, name); err != nil && !errors.Is(err, safefs.ErrNotDir) {
		cleanupf("%s: %v", bundleDir, err)
	}
}

// listRealDirs lists the real (non-symlink) directories in dir, opened without following a
// symlink; a missing dir lists nothing.
func listRealDirs(dir string) ([]string, error) {
	fd, err := safefs.OpenDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), dir)
	defer f.Close()
	ents, err := f.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if e.Type().IsDir() {
			out = append(out, e.Name())
		}
	}
	return out, nil
}
