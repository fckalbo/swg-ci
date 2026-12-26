package update_test

// W9 min_from_version (RULING (CTO) W9 FACT CHECK MIN_FROM_VERSION, P2). The signed manifest can
// carry a floor, min_from_version: the oldest release a box may update from. The updater parsed it
// and never checked it, so a box below the floor installed the bundle. Now a present floor that is
// not a release version is refused at parse, and verify (so apply too) refuses a box below it,
// naming both versions. An absent or empty floor means no floor; one equal to the installed
// version passes. Written before the fix: the floor-above, malformed and apply tests fail on
// d9c315eae.

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

// w9FloorBundle is a signed 1.2.0 bundle (w97FormatBundle) with min_from_version set to floor
// (nil: the key is absent).
func w9FloorBundle(t *testing.T, root string, floor *string) string {
	t.Helper()
	return w97FormatBundle(t, root, func(man map[string]any) {
		if floor == nil {
			delete(man, "min_from_version")
			return
		}
		man["min_from_version"] = *floor
	})
}

func strPtr(s string) *string { return &s }

// The box runs 1.1.0 (onN); each floor is above it.
func TestW9MinFromVersionAFloorAboveTheInstalledVersionIsRefused(t *testing.T) {
	for _, floor := range []string{"1.1.5", "r1.1.1", "1.1.0+1", "2.0.0"} {
		t.Run(floor, func(t *testing.T) {
			root := testRoot(t)
			deps := onN(t, root)
			bundle := w9FloorBundle(t, root, strPtr(floor))
			_, err := update.VerifyBundle(bundle, deps, "1.1.0")
			if err == nil {
				t.Fatalf("verify accepted a bundle whose floor %s is above the installed 1.1.0", floor)
			}
			for _, want := range []string{"min_from_version", floor, "1.1.0", "first"} {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("refusal %q does not name %q (want both versions and to apply the floor release first)", err, want)
				}
			}
		})
	}
}

func TestW9MinFromVersionAFloorAtOrBelowTheInstalledVersionPasses(t *testing.T) {
	for _, floor := range []string{"1.1.0", "r1.1.0", " 1.1.0 ", "1.0.0", "1"} {
		t.Run(floor, func(t *testing.T) {
			root := testRoot(t)
			deps := onN(t, root)
			bundle := w9FloorBundle(t, root, strPtr(floor))
			vr, err := update.VerifyBundle(bundle, deps, "1.1.0")
			if err != nil {
				t.Fatalf("verify refused a floor %q the installed 1.1.0 meets: %v", floor, err)
			}
			if vr.Manifest.MinFromVersion != floor {
				t.Fatalf("min_from_version parsed as %q, want %q", vr.Manifest.MinFromVersion, floor)
			}
		})
	}
	// Equal to the installed version, all the way through apply.
	root := testRoot(t)
	deps := onN(t, root)
	task, err := update.Apply(update.ApplyOptions{BundleDir: w9FloorBundle(t, root, strPtr("1.1.0")), StartedBy: "test", Deps: deps})
	if err != nil || task.State != "done" {
		t.Fatalf("apply with the floor equal to the installed version: %v %+v", err, task)
	}
}

func TestW9MinFromVersionNoFloorPasses(t *testing.T) {
	for name, floor := range map[string]*string{"absent": nil, "empty": strPtr("")} {
		t.Run(name, func(t *testing.T) {
			root := testRoot(t)
			deps := onN(t, root)
			bundle := w9FloorBundle(t, root, floor)
			if _, _, err := update.LoadManifest(filepath.Join(bundle, "manifest.json")); err != nil {
				t.Fatalf("parse of a manifest with no floor (%s): %v", name, err)
			}
			if _, err := update.VerifyBundle(bundle, deps, "1.1.0"); err != nil {
				t.Fatalf("verify of a bundle with no floor (%s): %v", name, err)
			}
		})
	}
}

// A floor that is present but not a release version is refused at parse, before the signature is
// even looked at. All-whitespace counts as present and malformed (it is not "", so a builder wrote
// it on purpose), not as "no floor".
func TestW9MinFromVersionAMalformedFloorIsRefusedAtParse(t *testing.T) {
	for _, floor := range []string{"r1.x", "1.2.3.4", "1.1.0+beta", "-1.0.0", "1..0", "r", "v1.1.0", "   ", "\t\n"} {
		t.Run(floor, func(t *testing.T) {
			root := testRoot(t)
			bundle := w9FloorBundle(t, root, strPtr(floor))
			raw := []byte(readText(t, filepath.Join(bundle, "manifest.json")))
			if _, err := update.ParseManifest(raw); err == nil || !strings.Contains(err.Error(), "min_from_version") {
				t.Fatalf("ParseManifest accepted the malformed floor %q: %v", floor, err)
			}
			w97RequireRefused(t, root, bundle, "min_from_version")
		})
	}
}

// Apply refuses through the same VerifyBundle gate: nothing staged, no rollback point, the state,
// release.env and previous/ unchanged, no image loaded and no restart.
func TestW9MinFromVersionApplyRefusesABoxBelowTheFloor(t *testing.T) {
	root := testRoot(t)
	deps := onN(t, root)
	loads, restarts := 0, 0
	deps.DockerLoad = func(string) error { loads++; return nil }
	deps.StackRestart = func() error { restarts++; return nil }
	if err := update.SaveState(&update.State{
		Phase:              update.PhaseDone,
		LastAppliedVersion: "1.1.0",
		LastAppliedSHA256:  strings.Repeat("ab", 32),
	}); err != nil {
		t.Fatal(err)
	}
	stateBefore := readText(t, update.StatePath())
	bundle := w9FloorBundle(t, root, strPtr("1.1.5"))
	before, err := update.CountBytesUnderUpdateRoot()
	if err != nil {
		t.Fatal(err)
	}

	task, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "test", Deps: deps})
	if err == nil || !strings.Contains(err.Error(), "min_from_version") || !strings.Contains(err.Error(), "1.1.5") || !strings.Contains(err.Error(), "1.1.0") {
		t.Fatalf("apply on 1.1.0 of a bundle with floor 1.1.5: %v (want the floor refusal naming both)", err)
	}
	if task == nil || task.State != "failed" || task.Error == nil || task.Error.Detail != err.Error() {
		t.Fatalf("task=%+v, want a failed task carrying the refusal", task)
	}
	if loads != 0 || restarts != 0 {
		t.Fatalf("a refused update loaded %d images and restarted %d times", loads, restarts)
	}
	after, err := update.CountBytesUnderUpdateRoot()
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatalf("update root grew from %d to %d bytes after the floor refusal", before, after)
	}
	for _, dir := range []string{update.StagingDir(), update.IncomingDir()} {
		entries, err := os.ReadDir(dir)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		if len(entries) != 0 {
			t.Fatalf("%s not empty after the floor refusal: %v", dir, entries)
		}
	}
	if got := readText(t, update.StatePath()); got != stateBefore {
		t.Fatalf("state.json changed by a refused update:\n%s\nwant:\n%s", got, stateBefore)
	}
	if got := readText(t, liveEnvPath(root)); got != envN {
		t.Fatalf("release.env changed by a refused update:\n%s", got)
	}
	mustKeepNMinus(t)
	mustHaveNoPoint(t)
	if _, err := os.Stat(filepath.Join(root, "opt/amastan/app.yaml")); err == nil {
		t.Fatal("a refused update installed app.yaml")
	}
}
