package update_test

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

func statusDoc(t *testing.T) map[string]any {
	t.Helper()
	st, err := update.ReadStatus()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]any{}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func readTasks(t *testing.T, kind string) []map[string]any {
	t.Helper()
	ents, err := os.ReadDir(update.TasksDir())
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(update.TasksDir(), e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		var rec map[string]any
		if err := json.Unmarshal(raw, &rec); err != nil {
			t.Fatal(err)
		}
		if rec["kind"] == kind {
			out = append(out, rec)
		}
	}
	return out
}

func i18nOf(t *testing.T, v any) (string, map[string]any) {
	t.Helper()
	m, _ := v.(map[string]any)
	if m == nil {
		t.Fatalf("not an i18n object: %v", v)
	}
	key, _ := m["key"].(string)
	params, _ := m["params"].(map[string]any)
	return key, params
}

// W4-U r3 follow-up 3: the Updates page's rollback offer names the version rollback restores.
// Status reads it from the kept slot (previous/release.env), never from state.json, and says
// "kept, version unknown" when the slot records none.
func TestStatusPreviousVersionComesFromTheKeptSlot(t *testing.T) {
	testRoot(t)
	// No slot: nothing kept, even when an older state.json still names a previous version.
	if err := update.SaveState(&update.State{Phase: update.PhaseFailed, PreviousVersion: "9.9.9"}); err != nil {
		t.Fatal(err)
	}
	doc := statusDoc(t)
	if doc["previous_kept"] != false || doc["previous_version"] != nil {
		t.Fatalf("no slot: previous_kept=%v previous_version=%v", doc["previous_kept"], doc["previous_version"])
	}

	slot := filepath.Join(update.PreviousDir(), "release.env")
	writeFile(t, slot, "GOBLIN_CONTROL_IMAGE=x\nAMASTAN_PRODUCT_IMAGE_TAG=abc\nAMASTAN_RELEASE_VERSION=1.0.0\n")
	doc = statusDoc(t)
	if doc["previous_kept"] != true || doc["previous_version"] != "1.0.0" {
		t.Fatalf("slot 1.0.0: previous_kept=%v previous_version=%v", doc["previous_kept"], doc["previous_version"])
	}

	// A slot from an image whose release.env has no release version: kept, version unknown.
	writeFile(t, slot, "AMASTAN_PRODUCT_IMAGE_TAG=r1.0.7-p1a2b3c\n")
	doc = statusDoc(t)
	if doc["previous_kept"] != true || doc["previous_version"] != nil {
		t.Fatalf("slot without version: previous_kept=%v previous_version=%v", doc["previous_kept"], doc["previous_version"])
	}

	// A symlinked slot is refused, never read through.
	outside := filepath.Join(t.TempDir(), "release.env")
	writeFile(t, outside, "AMASTAN_RELEASE_VERSION=6.6.6\n")
	if err := os.Remove(slot); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, slot); err != nil {
		t.Fatal(err)
	}
	if st, err := update.ReadStatus(); err == nil {
		t.Fatalf("symlinked slot read through: %+v", st)
	}
}

// The rollback Long task names the version it restores: its title and, when its restore fails,
// the rollback offer in error.next. Before, the title fell back to state.json's last applied
// version (the version being left) and the offer had no previous_version at all ("Roll back to .").
// W4-U rollback slots: once the slot's bytes are back (here the restart then fails) its version is
// the installed one, so the task no longer offers a rollback to it (that would do nothing).
func TestRollbackTaskNamesTheRestoredVersion(t *testing.T) {
	root := testRoot(t)
	leaving := "AMASTAN_PRODUCT_IMAGE_TAG=new\nAMASTAN_RELEASE_VERSION=1.1.0\n"
	writeFile(t, filepath.Join(root, "etc/amastan/release.env"), leaving)
	writeFile(t, filepath.Join(update.PreviousDir(), "release.env"), "AMASTAN_PRODUCT_IMAGE_TAG=old\nAMASTAN_RELEASE_VERSION=1.0.0\n")
	if err := update.SaveState(&update.State{Phase: update.PhaseDone, LastAppliedVersion: "1.1.0"}); err != nil {
		t.Fatal(err)
	}
	deps := baseDeps(t)
	deps.StackRestart = func() error { return errors.New("restart failed") }

	// The restore itself fails (a kept copy does not match its digest): nothing is back, the
	// task offers the rollback to 1.0.0 again.
	corruptSlot(t, update.PreviousDir())
	task, err := update.Rollback(update.RollbackOptions{StartedBy: "cli", Deps: deps, Reason: "manual"})
	if err == nil || task == nil || task.State != "failed" {
		t.Fatalf("rollback: task=%+v err=%v", task, err)
	}
	recs := readTasks(t, "rollback")
	if len(recs) != 1 {
		t.Fatalf("rollback records: %v", recs)
	}
	if key, params := i18nOf(t, recs[0]["title"]); key != "task.title.rollback" || params["previous_version"] != "1.0.0" {
		t.Fatalf("title %s %v, want task.title.rollback previous_version=1.0.0", key, params)
	}
	errObj, _ := recs[0]["error"].(map[string]any)
	if key, params := i18nOf(t, errObj["next"]); key != "update.rollbackOffer" || params["previous_version"] != "1.0.0" {
		t.Fatalf("next %s %v, want update.rollbackOffer previous_version=1.0.0", key, params)
	}
	if body := readText(t, filepath.Join(root, "etc/amastan/release.env")); body != leaving {
		t.Fatalf("release.env changed by a failed restore: %s", body)
	}

	// Restored, then the restart fails: 1.0.0 is installed now, no rollback offer to it.
	if err := os.RemoveAll(filepath.Join(update.PreviousDir(), "point.json")); err != nil {
		t.Fatal(err)
	}
	task, err = update.Rollback(update.RollbackOptions{StartedBy: "cli", Deps: deps, Reason: "manual"})
	if err == nil || task == nil || task.State != "failed" {
		t.Fatalf("rollback: task=%+v err=%v", task, err)
	}
	if task.Error.Next.Key != "update.refuseHealth" {
		t.Fatalf("next %+v after a restore whose restart failed, want update.refuseHealth (no rollback to the installed version)", task.Error.Next)
	}
	if key, params := i18nOf(t, map[string]any{"key": task.Title.Key, "params": task.Title.Params}); key != "task.title.rollback" || params["previous_version"] != "1.0.0" {
		t.Fatalf("title %s %v", key, params)
	}
	body, _ := os.ReadFile(filepath.Join(root, "etc/amastan/release.env"))
	if !strings.Contains(string(body), "AMASTAN_RELEASE_VERSION=1.0.0") {
		t.Fatalf("restored release.env: %s", body)
	}
}

// corruptSlot adds to a slot a point.json whose one kept copy does not match its digest, so a
// restore from it fails before anything is written.
func corruptSlot(t *testing.T, slot string) {
	t.Helper()
	writeFile(t, filepath.Join(slot, "files", "0"), "abc")
	writeFile(t, filepath.Join(slot, "point.json"), `{"format":1,"created_at":"x","files":[{"path":"config/my_wasm_filter.wasm","existed":true,"saved":"0","mode":420,"uid":0,"gid":0,"size":3,"sha256":"`+strings.Repeat("0", 64)+`"}],"created_dirs":[]}`)
}

// A slot that records no readable version: the task says "unknown" with its own keys instead of
// an empty or invented version.
func TestRollbackTaskSaysUnknownWhenTheSlotHasNoVersion(t *testing.T) {
	testRoot(t)
	writeFile(t, filepath.Join(update.PreviousDir(), "release.env"), "AMASTAN_PRODUCT_IMAGE_TAG=not-a-version\n")
	corruptSlot(t, update.PreviousDir())
	if err := update.SaveState(&update.State{Phase: update.PhaseDone, LastAppliedVersion: "1.1.0", PreviousVersion: "1.0.0"}); err != nil {
		t.Fatal(err)
	}
	deps := baseDeps(t)
	deps.StackRestart = func() error { return errors.New("restart failed") }
	if _, err := update.Rollback(update.RollbackOptions{StartedBy: "cli", Deps: deps, Reason: "manual"}); err == nil {
		t.Fatal("rollback must fail at the restore")
	}
	recs := readTasks(t, "rollback")
	if len(recs) != 1 {
		t.Fatalf("rollback records: %v", recs)
	}
	if key, params := i18nOf(t, recs[0]["title"]); key != "task.title.rollbackUnknown" || len(params) != 0 {
		t.Fatalf("title %s %v, want task.title.rollbackUnknown", key, params)
	}
	errObj, _ := recs[0]["error"].(map[string]any)
	if key, params := i18nOf(t, errObj["next"]); key != "update.rollbackOfferUnknown" || len(params) != 0 {
		t.Fatalf("next %s %v, want update.rollbackOfferUnknown", key, params)
	}
}

// An update whose health never turns green names the version it replaced (the run's rollback
// point), never "Roll back to .": while the automatic rollback runs, the task offers the rollback
// to 1.0.0; once it brought 1.0.0 back, the task says so (update.autoRolledBack 1.0.0) instead of
// offering a rollback to the version now running.
func TestHealthTimeoutOfferNamesThePreviousVersion(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.1.0", keys, false)
	deps := baseDeps(t)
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
	var during map[string]any
	deps.StackRestart = func() error {
		restarts++
		if restarts == 2 { // the automatic rollback's restart
			if recs := readTasks(t, "update"); len(recs) == 1 {
				during, _ = recs[0]["error"].(map[string]any)
			}
		}
		return nil
	}
	deps.EdgeReady = func() (bool, error) { return restarts != 1, nil }
	if _, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "cli", Deps: deps}); err == nil {
		t.Fatal("expected the health timeout")
	}
	if key, params := i18nOf(t, during["next"]); key != "update.rollbackOffer" || params["previous_version"] != "1.0.0" {
		t.Fatalf("next while rolling back %s %v, want update.rollbackOffer previous_version=1.0.0", key, params)
	}
	recs := readTasks(t, "update")
	if len(recs) != 1 {
		t.Fatalf("update records: %v", recs)
	}
	errObj, _ := recs[0]["error"].(map[string]any)
	if key, params := i18nOf(t, errObj["next"]); key != "update.autoRolledBack" || params["previous_version"] != "1.0.0" {
		t.Fatalf("next %s %v, want update.autoRolledBack previous_version=1.0.0", key, params)
	}
}
