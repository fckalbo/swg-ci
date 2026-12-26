package update_test

// W9 Goblin pins (RULING (CTO) Q-GOBLIN-BRIDGE (B), FINDING UPDATE-GOBLIN-PINS-KEPT P1). The update
// kept the box's GOBLIN_* lines in release.env, so an updated box ran the base release's Goblin
// images under the new Goblin compose. Now the update puts the bundle's pins (its
// config/goblin/IMAGE, parsed strictly) into release.env; a bundle without that file, or with a
// malformed one, is refused before anything changes. The rollback point still restores the old
// release.env bytes. Written before the fix: each test here fails on 1031219f3.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

// The box on N: its release.env has the base release's Goblin pins, a comment and a key the
// update does not own.
const goblinEnvN = "# written by write-release-env-from-manifest.sh\n" +
	"AMASTAN_PRODUCT_IMAGE_TAG=r1.1.0-n\n" +
	"AMASTAN_RELEASE_VERSION=1.1.0\n" +
	"GOBLIN_CONTROL_IMAGE=goblin-control:05f7252\n" +
	"GOBLIN_RUNNER_IMAGE=goblin-runner:05f7252\n" +
	"GOBLIN_VENDORED_COMMIT=05f72525fdd4b5ee85af2624e8889b0c37e2a000\n" +
	"AMASTAN_OTHER_KEY=kept\n"

// The bundle's pins (572d823, the release this fix ships).
const goblinImage572 = "# Vendored Goblin stack (third_party/goblin/PIN).\n" +
	"GOBLIN_VENDORED_COMMIT=572d82336b47f0ce7e83158388ae4e9593125989\n" +
	"GOBLIN_CONTROL_IMAGE=goblin-control:572d823\n" +
	"GOBLIN_RUNNER_IMAGE=goblin-runner:572d823\n"

func goblinOnN(t *testing.T, root string) update.Deps {
	t.Helper()
	deps := onN(t, root)
	writeFile(t, liveEnvPath(root), goblinEnvN)
	return deps
}

func goblinBundle(t *testing.T, root string, image *string) string {
	t.Helper()
	return buildBundleGoblin(t, root, "lite", "1.2.0", genKeys(t, t.TempDir()), false, image)
}

func TestW9GoblinPinsTheUpdateWritesTheBundlesPinsIntoReleaseEnv(t *testing.T) {
	root := testRoot(t)
	deps := goblinOnN(t, root)
	image := goblinImage572
	task, err := update.Apply(update.ApplyOptions{BundleDir: goblinBundle(t, root, &image), StartedBy: "test", Deps: deps})
	if err != nil || task.State != "done" {
		t.Fatalf("apply: %v %+v", err, task)
	}
	vars, err := stackenv.LoadReleaseEnv()
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"GOBLIN_VENDORED_COMMIT":    "572d82336b47f0ce7e83158388ae4e9593125989",
		"GOBLIN_CONTROL_IMAGE":      "goblin-control:572d823",
		"GOBLIN_RUNNER_IMAGE":       "goblin-runner:572d823",
		"AMASTAN_PRODUCT_IMAGE_TAG": "deadbeef",
		"AMASTAN_RELEASE_VERSION":   "1.2.0",
		"AMASTAN_OTHER_KEY":         "kept",
	}
	for k, v := range want {
		if vars[k] != v {
			t.Fatalf("release.env %s=%q, want %q (the bundle's Goblin pins, every other line kept)", k, vars[k], v)
		}
	}
	body := readText(t, liveEnvPath(root))
	for _, k := range []string{"GOBLIN_VENDORED_COMMIT=", "GOBLIN_CONTROL_IMAGE=", "GOBLIN_RUNNER_IMAGE="} {
		if strings.Count(body, k) != 1 {
			t.Fatalf("%s is not on exactly one line:\n%s", k, body)
		}
	}
	if !strings.HasPrefix(body, "# written by write-release-env-from-manifest.sh\n") || strings.Contains(body, "05f7252") {
		t.Fatalf("comment lost or an old pin kept:\n%s", body)
	}
}

func TestW9GoblinPinsTheManualRollbackRestoresTheOldPins(t *testing.T) {
	root := testRoot(t)
	deps := goblinOnN(t, root)
	image := goblinImage572
	if task, err := update.Apply(update.ApplyOptions{BundleDir: goblinBundle(t, root, &image), StartedBy: "test", Deps: deps}); err != nil || task.State != "done" {
		t.Fatalf("apply: %v %+v", err, task)
	}
	if !strings.Contains(readText(t, liveEnvPath(root)), "goblin-control:572d823") {
		t.Fatalf("the update did not write the bundle's pins:\n%s", readText(t, liveEnvPath(root)))
	}
	if _, err := update.Rollback(update.RollbackOptions{StartedBy: "cli", Deps: baseDeps(t), Reason: "manual"}); err != nil {
		t.Fatal(err)
	}
	if got := readText(t, liveEnvPath(root)); got != goblinEnvN {
		t.Fatalf("release.env after the rollback:\n%s\nwant the bytes before the update:\n%s", got, goblinEnvN)
	}
}

func TestW9GoblinPinsTheAutomaticRollbackRestoresTheOldPins(t *testing.T) {
	root := testRoot(t)
	deps := goblinOnN(t, root)
	image := goblinImage572
	deps = timeoutDeps(deps)
	restart := deps.StackRestart
	var atFirstRestart string
	deps.StackRestart = func() error {
		if atFirstRestart == "" {
			atFirstRestart = readText(t, liveEnvPath(root))
		}
		return restart()
	}
	if _, err := update.Apply(update.ApplyOptions{BundleDir: goblinBundle(t, root, &image), StartedBy: "test", Deps: deps}); err == nil {
		t.Fatal("expected the health timeout")
	}
	if !strings.Contains(atFirstRestart, "GOBLIN_CONTROL_IMAGE=goblin-control:572d823\n") {
		t.Fatalf("the update's restart ran with release.env:\n%s\nwant the bundle's Goblin pins", atFirstRestart)
	}
	if got := readText(t, liveEnvPath(root)); got != goblinEnvN {
		t.Fatalf("release.env after the automatic rollback:\n%s\nwant the bytes before the update:\n%s", got, goblinEnvN)
	}
	mustHaveNoPoint(t)
}

func TestW9GoblinPinsABundleWithoutImageIsRefused(t *testing.T) {
	root := testRoot(t)
	deps := goblinOnN(t, root)
	bundle := goblinBundle(t, root, nil)
	if _, err := update.VerifyBundle(bundle, deps, "1.1.0"); err == nil || !strings.Contains(err.Error(), "config/goblin/IMAGE") {
		t.Fatalf("verify of a bundle without config/goblin/IMAGE: %v (want a refusal naming it)", err)
	}
	if _, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "test", Deps: deps}); err == nil || !strings.Contains(err.Error(), "config/goblin/IMAGE") {
		t.Fatalf("apply of a bundle without config/goblin/IMAGE: %v (want a refusal naming it)", err)
	}
	if got := readText(t, liveEnvPath(root)); got != goblinEnvN {
		t.Fatalf("a refused update changed release.env:\n%s", got)
	}
	mustHaveNoPoint(t)
}

func TestW9GoblinPinsAMalformedImageIsRefused(t *testing.T) {
	ok := "GOBLIN_VENDORED_COMMIT=572d82336b47f0ce7e83158388ae4e9593125989\nGOBLIN_CONTROL_IMAGE=goblin-control:572d823\nGOBLIN_RUNNER_IMAGE=goblin-runner:572d823\n"
	cases := map[string]string{
		"empty":                "",
		"comments only":        "# nothing\n",
		"a key missing":        "GOBLIN_VENDORED_COMMIT=572d82336b47f0ce7e83158388ae4e9593125989\nGOBLIN_CONTROL_IMAGE=goblin-control:572d823\n",
		"a key twice":          ok + "GOBLIN_RUNNER_IMAGE=goblin-runner:572d823\n",
		"an unknown key":       ok + "GOBLIN_EXTRA=1\n",
		"a line without =":     ok + "GOBLIN_RUNNER_IMAGE\n",
		"a short commit":       strings.Replace(ok, "572d82336b47f0ce7e83158388ae4e9593125989", "572d823", 1),
		"an upper-case commit": strings.Replace(ok, "572d82336b47f0ce7e83158388ae4e9593125989", "572D82336B47F0CE7E83158388AE4E9593125989", 1),
		"another image name":   strings.Replace(ok, "goblin-control:572d823", "evil/goblin-control:572d823", 1),
		"runner as control":    strings.Replace(ok, "goblin-control:572d823", "goblin-runner:572d823", 1),
		"no tag":               strings.Replace(ok, "goblin-runner:572d823", "goblin-runner", 1),
		"a space in a value":   strings.Replace(ok, "goblin-runner:572d823", "goblin-runner:572d823 x", 1),
		"a space around =":     strings.Replace(ok, "GOBLIN_RUNNER_IMAGE=", "GOBLIN_RUNNER_IMAGE = ", 1),
		"a quoted value":       strings.Replace(ok, "goblin-runner:572d823", `"goblin-runner:572d823"`, 1),
		"a trailing comment":   strings.Replace(ok, "goblin-runner:572d823", "goblin-runner:572d823 # x", 1),
		"a CR line end":        strings.ReplaceAll(ok, "\n", "\r\n"),
		"a NUL byte":           ok + "\x00",
		"an export prefix":     strings.Replace(ok, "GOBLIN_RUNNER_IMAGE=", "export GOBLIN_RUNNER_IMAGE=", 1),
		"too big":              ok + "#" + strings.Repeat("x", 8192) + "\n",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			root := testRoot(t)
			deps := goblinOnN(t, root)
			b := body
			bundle := goblinBundle(t, root, &b)
			if _, err := update.VerifyBundle(bundle, deps, "1.1.0"); err == nil || !strings.Contains(err.Error(), "config/goblin/IMAGE") {
				t.Fatalf("verify accepted a malformed config/goblin/IMAGE (%s): %v", name, err)
			}
		})
	}
	// One through apply: refused before anything changes.
	root := testRoot(t)
	deps := goblinOnN(t, root)
	bad := cases["an unknown key"]
	if _, err := update.Apply(update.ApplyOptions{BundleDir: goblinBundle(t, root, &bad), StartedBy: "test", Deps: deps}); err == nil {
		t.Fatal("apply accepted a malformed config/goblin/IMAGE")
	}
	if got := readText(t, liveEnvPath(root)); got != goblinEnvN {
		t.Fatalf("a refused update changed release.env:\n%s", got)
	}
	if _, err := os.Stat(filepath.Join(root, "opt/amastan/config/goblin/IMAGE")); err == nil {
		t.Fatal("a refused update installed config/goblin/IMAGE")
	}
}
