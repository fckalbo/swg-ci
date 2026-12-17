package update_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

const uploadID = "0123456789abcdef0123456789abcdef"

// uploadedBundle builds a signed bundle and moves it where amastan-agent stores an Admin UI
// upload: <update root>/upload/<32 hex>.
func uploadedBundle(t *testing.T, root string) string {
	t.Helper()
	keys := genKeys(t, t.TempDir())
	src := buildBundle(t, root, "lite", "1.1.0", keys, false)
	up := filepath.Join(update.Root(), "upload") // amastan-agent's upload dir (update.UploadDir)
	dst := filepath.Join(up, uploadID)
	if err := os.MkdirAll(up, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(src, dst); err != nil {
		t.Fatal(err)
	}
	return dst
}

func entries(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

func mustExist(t *testing.T, p string) {
	t.Helper()
	if _, err := os.Lstat(p); err != nil {
		t.Fatalf("%s must stay: %v", p, err)
	}
}

func mustBeGone(t *testing.T, p string) {
	t.Helper()
	if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s must be removed (err=%v)", p, err)
	}
}

// W4-U r3 follow-up 4: a finished update leaves neither the uploaded file nor the staging copy
// on the update volume (the pre-check wants 2x bundle + margin free there). previous/ stays.
func TestApplyRemovesItsCopiesAndKeepsPrevious(t *testing.T) {
	root := testRoot(t)
	bundle := uploadedBundle(t, root)
	task, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "admin-ui", Deps: baseDeps(t)})
	if err != nil || task.State != "done" {
		t.Fatalf("apply: %v %+v", err, task)
	}
	mustBeGone(t, bundle)
	if got := entries(t, update.StagingDir()); len(got) != 0 {
		t.Fatalf("staging left behind: %v", got)
	}
	mustExist(t, filepath.Join(update.PreviousDir(), "release.env"))
	mustExist(t, update.StatePath())
}

// A failed update (here: docker load) removes its copies too; the box is unchanged and a retry
// starts from a new upload. The kept slot is untouched (W4-U rollback slots: a failed update
// never replaces previous/; its own rollback point goes).
func TestFailedApplyRemovesItsCopies(t *testing.T) {
	root := testRoot(t)
	const kept = "AMASTAN_PRODUCT_IMAGE_TAG=r0.9.0-k\nAMASTAN_RELEASE_VERSION=0.9.0\n"
	writeFile(t, filepath.Join(update.PreviousDir(), "release.env"), kept)
	bundle := uploadedBundle(t, root)
	deps := baseDeps(t)
	deps.DockerLoad = func(string) error { return errors.New("docker load: no space left on device") }
	task, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "admin-ui", Deps: deps})
	if err == nil || task == nil || task.State != "failed" {
		t.Fatalf("apply must fail: %v %+v", err, task)
	}
	mustBeGone(t, bundle)
	if got := entries(t, update.StagingDir()); len(got) != 0 {
		t.Fatalf("staging left behind: %v", got)
	}
	mustExist(t, filepath.Join(update.PreviousDir(), "release.env"))
	if b, err := os.ReadFile(filepath.Join(update.PreviousDir(), "release.env")); err != nil || string(b) != kept {
		t.Fatalf("previous/ changed by a failed update: %q %v", b, err)
	}
	mustBeGone(t, update.RollbackPointDir())
}

// Refused by a pre-check before anything ran (here: no recent backup): the uploaded file stays so
// the operator can make a backup and install it without uploading it again. amastan-agent removes
// it after a day (agent.SweepUpdateSlots) or when another file is uploaded.
func TestRefusedApplyKeepsTheUploadForRetry(t *testing.T) {
	root := testRoot(t)
	bundle := uploadedBundle(t, root)
	deps := baseDeps(t)
	deps.LatestBackupAt = func() (time.Time, bool, error) { return time.Time{}, false, nil }
	if _, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "admin-ui", Deps: deps}); err == nil {
		t.Fatal("apply must be refused without a backup")
	}
	mustExist(t, filepath.Join(bundle, "manifest.json"))
	if got := entries(t, update.StagingDir()); len(got) != 0 {
		t.Fatalf("staging written by a refused apply: %v", got)
	}
}

// Only slots the feature made are removed: a bundle an operator placed elsewhere under the update
// root (console `amastan-priv update-apply PATH`) stays.
func TestApplyKeepsAnOperatorBundle(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	src := buildBundle(t, root, "lite", "1.1.0", keys, false)
	own := filepath.Join(update.Root(), "my-bundle")
	if err := os.Rename(src, own); err != nil {
		t.Fatal(err)
	}
	if _, err := update.Apply(update.ApplyOptions{BundleDir: own, StartedBy: "console", Deps: baseDeps(t)}); err != nil {
		t.Fatal(err)
	}
	mustExist(t, filepath.Join(own, "manifest.json"))
	if got := entries(t, update.StagingDir()); len(got) != 0 {
		t.Fatalf("staging left behind: %v", got)
	}
}

// The `amastan update apply PATH` copy (incoming/<name>) goes when the run ends.
func TestApplyRemovesTheCLICopy(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	src := buildBundle(t, root, "lite", "1.1.0", keys, false)
	copyDir := filepath.Join(update.IncomingDir(), "bundle")
	if err := os.Rename(src, copyDir); err != nil {
		t.Fatal(err)
	}
	if _, err := update.Apply(update.ApplyOptions{BundleDir: copyDir, StartedBy: "cli", Deps: baseDeps(t)}); err != nil {
		t.Fatal(err)
	}
	mustBeGone(t, copyDir)
}

// A staging copy left by a run that was cut (power loss) is removed by the next Apply, without
// following links out of it; other names in staging/ are not the feature's and stay.
func TestApplySweepsStagingLeftByAnInterruptedRun(t *testing.T) {
	root := testRoot(t)
	outside := t.TempDir()
	writeFile(t, filepath.Join(outside, "keep.txt"), "keep")
	stale := filepath.Join(update.StagingDir(), "0123456789ab")
	writeFile(t, filepath.Join(stale, "images", "sidecar.tar.zst"), "old image bytes")
	if err := os.Symlink(outside, filepath.Join(stale, "images", "out")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(update.StagingDir(), "NOTES"), "operator note")
	bundle := uploadedBundle(t, root)
	if _, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "admin-ui", Deps: baseDeps(t)}); err != nil {
		t.Fatal(err)
	}
	mustBeGone(t, stale)
	mustExist(t, filepath.Join(update.StagingDir(), "NOTES"))
	mustExist(t, filepath.Join(outside, "keep.txt"))
}

// Boot recovery / a manual rollback ends with no staging copy left, and keeps previous/. (W4-U
// rollback slots: the cut run left its rollback point, which is what boot recovery restores.)
func TestRollbackSweepsStagingAndKeepsPrevious(t *testing.T) {
	testRoot(t)
	writeFile(t, filepath.Join(update.PreviousDir(), "release.env"), "AMASTAN_PRODUCT_IMAGE_TAG=old\nAMASTAN_RELEASE_VERSION=1.0.0\n")
	writeFile(t, filepath.Join(update.RollbackPointDir(), "release.env"), "AMASTAN_PRODUCT_IMAGE_TAG=abc123\nAMASTAN_RELEASE_VERSION=1.0.0\n")
	stale := filepath.Join(update.StagingDir(), "abcdef012345")
	writeFile(t, filepath.Join(stale, "manifest.json"), "{}")
	if err := update.SaveState(&update.State{Phase: update.PhaseLoadingImages, ReleaseVersion: "1.1.0"}); err != nil {
		t.Fatal(err)
	}
	task, err := update.BootRecover(baseDeps(t))
	if err != nil || task == nil || task.State != "done" {
		t.Fatalf("boot recover: %v %+v", err, task)
	}
	mustBeGone(t, stale)
	mustExist(t, filepath.Join(update.PreviousDir(), "release.env"))
	mustBeGone(t, update.RollbackPointDir())
}
