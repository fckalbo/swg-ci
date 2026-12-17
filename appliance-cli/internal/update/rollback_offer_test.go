package update_test

import (
	"bytes"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

// Problem 2: status set previous_kept whenever previous/release.env existed, so after a rollback
// (or with an old previous/ = installed) the page offered "Roll back to <the version running
// now>". Now status says whether a rollback would change anything (rollback_available), and
// Rollback refuses one that would not, before any record or change.
func TestNoRollbackOfferToTheVersionRunningNow(t *testing.T) {
	root := testRoot(t)
	deps := onN(t, root)
	if doc := statusDoc(t); doc["rollback_available"] != true || doc["previous_version"] != "1.0.0" {
		t.Fatalf("N-1 kept while N runs: %v", doc)
	}

	// Roll back to N-1. previous/ stays as it is: it now records the version running.
	if _, err := update.Rollback(update.RollbackOptions{StartedBy: "cli", Deps: deps, Reason: "manual"}); err != nil {
		t.Fatal(err)
	}
	mustKeepNMinus(t)
	doc := statusDoc(t)
	if doc["previous_kept"] != true || doc["previous_version"] != "1.0.0" || doc["installed_version"] != "1.0.0" || doc["rollback_available"] != false {
		t.Fatalf("after the rollback: %v, want kept 1.0.0 = installed, rollback_available false", doc)
	}
	before := readTasks(t, "rollback")
	stBefore, _ := update.LoadState()
	task, err := update.Rollback(update.RollbackOptions{StartedBy: "cli", Deps: deps, Reason: "manual"})
	var nothing update.ErrNothingToRollBack
	if task != nil || !errors.As(err, &nothing) || !strings.Contains(err.Error(), "1.0.0 is kept for rollback and is the version running now") {
		t.Fatalf("second rollback: task=%+v err=%v", task, err)
	}
	if after := readTasks(t, "rollback"); len(after) != len(before) {
		t.Fatalf("a refused rollback wrote a task record: %d -> %d", len(before), len(after))
	}
	if st, _ := update.LoadState(); st.Phase != stBefore.Phase || st.TaskID != stBefore.TaskID {
		t.Fatalf("a refused rollback changed the state: %+v -> %+v", stBefore, st)
	}
	var out bytes.Buffer
	if code := update.RunCLI([]string{"status"}, &out, &bytes.Buffer{}); code != 0 || !strings.Contains(out.String(), "previous=1.0.0 rollback=no") {
		t.Fatalf("amastan update status: %d %q", code, out.String())
	}

	// Same version spelled with a leading r: still the same release.
	writeFile(t, filepath.Join(update.PreviousDir(), "release.env"), "AMASTAN_RELEASE_VERSION=r1.0.0\n")
	if doc := statusDoc(t); doc["rollback_available"] != false {
		t.Fatalf("r1.0.0 kept, 1.0.0 installed: %v", doc)
	}
	// A kept version that cannot be read might still differ: offered (honest "unknown").
	writeFile(t, filepath.Join(update.PreviousDir(), "release.env"), "AMASTAN_PRODUCT_IMAGE_TAG=r1.0.7-p1a2b3c\n")
	if doc := statusDoc(t); doc["previous_kept"] != true || doc["previous_version"] != nil || doc["rollback_available"] != true {
		t.Fatalf("unknown kept version: %v", doc)
	}
	// An unfinished rollback from previous/ is offered again (its files may not all be back).
	writeFile(t, filepath.Join(update.PreviousDir(), "release.env"), envNMinus)
	if err := update.SaveState(&update.State{Phase: update.PhaseRollingBack}); err != nil {
		t.Fatal(err)
	}
	if doc := statusDoc(t); doc["rollback_available"] != true {
		t.Fatalf("cut rollback: %v", doc)
	}
	// So is a pending rollback point, even one that records the installed version.
	writeFile(t, filepath.Join(update.RollbackPointDir(), "release.env"), envNMinus)
	if err := update.SaveState(&update.State{Phase: update.PhaseFailed}); err != nil {
		t.Fatal(err)
	}
	if doc := statusDoc(t); doc["previous_version"] != "1.0.0" || doc["rollback_available"] != true {
		t.Fatalf("pending point = installed: %v", doc)
	}
	if _, err := update.Rollback(update.RollbackOptions{StartedBy: "cli", Deps: deps, Reason: "manual"}); err != nil {
		t.Fatalf("rollback of a pending point that records the installed version: %v", err)
	}
	mustHaveNoPoint(t)
}

// The failed update's task, once its automatic rollback ended: a rollback is offered only while
// the run's point is still pending; once its bytes are back, it says what happened.
func TestFailedUpdateTaskOffersOnlyAPendingPoint(t *testing.T) {
	t.Run("rollback restart fails", func(t *testing.T) {
		root := testRoot(t)
		keys := genKeys(t, t.TempDir())
		bundle := buildBundle(t, root, "lite", "1.2.0", keys, false)
		deps := onN(t, root)
		deps.StackRestart = func() error { return errors.New("compose up failed") }
		task, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "test", Deps: deps})
		if err == nil || task.State != "failed" {
			t.Fatalf("apply: %v %+v", err, task)
		}
		if task.Error.Next.Key != "update.refuseHealth" {
			t.Fatalf("next %+v, want update.refuseHealth (N is back; no rollback to it)", task.Error.Next)
		}
		if got := readText(t, liveEnvPath(root)); got != envN {
			t.Fatalf("release.env %q", got)
		}
		mustHaveNoPoint(t)
		if doc := statusDoc(t); doc["previous_version"] != "1.0.0" || doc["rollback_available"] != true {
			t.Fatalf("status: %v (N-1 is still the rollback)", doc)
		}
	})
	t.Run("rollback restore fails", func(t *testing.T) {
		root := testRoot(t)
		keys := genKeys(t, t.TempDir())
		bundle := buildBundle(t, root, "lite", "1.2.0", keys, false)
		deps := onN(t, root)
		deps.StackRestart = func() error {
			// The update's restart fails, and the run's point no longer matches its digest.
			corruptSlot(t, update.RollbackPointDir())
			return errors.New("compose up failed")
		}
		task, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "test", Deps: deps})
		if err == nil || task.State != "failed" {
			t.Fatalf("apply: %v %+v", err, task)
		}
		if task.Error.Next.Key != "update.rollbackOffer" || task.Error.Next.Params["previous_version"] != "1.1.0" {
			t.Fatalf("next %+v, want update.rollbackOffer 1.1.0 (the point is pending)", task.Error.Next)
		}
		mustExist(t, filepath.Join(update.RollbackPointDir(), "release.env"))
		mustKeepNMinus(t)
		if doc := statusDoc(t); doc["previous_version"] != "1.1.0" || doc["rollback_available"] != true {
			t.Fatalf("status: %v, want the pending point 1.1.0", doc)
		}
		if got := readText(t, liveEnvPath(root)); got != envNext {
			t.Fatalf("release.env %q", got)
		}
	})
}
