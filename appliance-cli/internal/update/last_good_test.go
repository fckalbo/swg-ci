package update_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

const lastGoodSHA = "1111111111111111111111111111111111111111111111111111111111111111"

func seedLastGood(t *testing.T) {
	t.Helper()
	if err := update.SaveState(&update.State{Phase: update.PhaseDone, LastAppliedVersion: "1.1.0", LastAppliedSHA256: lastGoodSHA, PreviousVersion: "1.0.0"}); err != nil {
		t.Fatal(err)
	}
}

func mustShowLastGood(t *testing.T, when string) {
	t.Helper()
	doc := statusDoc(t) // the JSON amastan-agent and the sidecar pass on
	if doc["last_applied_version"] != "1.1.0" || doc["last_applied_sha256"] != lastGoodSHA {
		t.Fatalf("%s: status last applied %v %v, want 1.1.0 and its hash", when, doc["last_applied_version"], doc["last_applied_sha256"])
	}
	raw, err := update.LoadState()
	if err != nil || raw.PreviousVersion != "1.0.0" {
		t.Fatalf("%s: state previous_version %+v %v", when, raw, err)
	}
}

// Problem 4: Apply started from a fresh state.json, so the last good update's version and hash
// disappeared while a newer one ran, and for good when it failed. They now stay until a new update
// is confirmed healthy.
func TestLastGoodUpdateStaysVisibleUntilANewOneIsHealthy(t *testing.T) {
	cases := map[string]func(update.Deps) update.Deps{
		"docker load fails": func(d update.Deps) update.Deps {
			d.DockerLoad = func(string) error { mustShowLastGood(t, "while loading"); return errors.New("no space") }
			return d
		},
		"health timeout": timeoutDeps,
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			root := testRoot(t)
			deps := mutate(onN(t, root))
			seedLastGood(t)
			keys := genKeys(t, t.TempDir())
			if _, err := update.Apply(update.ApplyOptions{BundleDir: buildBundle(t, root, "lite", "1.2.0", keys, false), StartedBy: "test", Deps: deps}); err == nil {
				t.Fatal("apply must fail")
			}
			mustShowLastGood(t, "after the failed update")
		})
	}
	t.Run("healthy update replaces it", func(t *testing.T) {
		root := testRoot(t)
		deps := onN(t, root)
		seedLastGood(t)
		deps.DockerLoad = func(string) error { mustShowLastGood(t, "while loading"); return nil }
		keys := genKeys(t, t.TempDir())
		bundle := buildBundle(t, root, "lite", "1.2.0", keys, false)
		want := shaFile(t, bundle+"/manifest.json")
		if _, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "test", Deps: deps}); err != nil {
			t.Fatal(err)
		}
		if doc := statusDoc(t); doc["last_applied_version"] != "1.2.0" || doc["last_applied_sha256"] != want {
			t.Fatalf("after a healthy update: %v %v", doc["last_applied_version"], doc["last_applied_sha256"])
		}
	})
}

// The replay gate reads the last applied version: a failed update used to erase it, so a bundle
// older than an update applied earlier (and rolled back) passed verify again.
func TestFailedApplyKeepsTheLastAppliedReplayGate(t *testing.T) {
	root := testRoot(t)
	deps := onN(t, root) // installed 1.1.0 (e.g. rolled back from 1.3.0)
	if err := update.SaveState(&update.State{Phase: update.PhaseDone, LastAppliedVersion: "1.3.0", LastAppliedSHA256: lastGoodSHA}); err != nil {
		t.Fatal(err)
	}
	keys := genKeys(t, t.TempDir())
	failing := deps
	failing.DockerLoad = func(string) error { return errors.New("no space") }
	if _, err := update.Apply(update.ApplyOptions{BundleDir: buildBundle(t, root, "lite", "1.4.0", keys, false), StartedBy: "test", Deps: failing}); err == nil {
		t.Fatal("apply must fail")
	}
	_, err := update.VerifyBundle(buildBundle(t, root, "lite", "1.2.0", keys, false), deps, "1.1.0")
	if err == nil || !strings.Contains(err.Error(), "not newer than last applied 1.3.0") {
		t.Fatalf("1.2.0 after 1.3.0 was applied: %v", err)
	}
}

// The verify-only stage keeps the last good update too.
func TestRecordVerifiedKeepsTheLastGoodUpdate(t *testing.T) {
	root := testRoot(t)
	deps := onN(t, root)
	seedLastGood(t)
	keys := genKeys(t, t.TempDir())
	vr, err := update.VerifyBundle(buildBundle(t, root, "lite", "1.2.0", keys, false), deps, "1.1.0")
	if err != nil {
		t.Fatal(err)
	}
	if wrote, err := update.RecordVerified(vr); err != nil || !wrote {
		t.Fatalf("record verified: %v %v", wrote, err)
	}
	mustShowLastGood(t, "after a verify-only stage")
}
