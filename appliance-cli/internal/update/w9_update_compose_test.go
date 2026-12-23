package update_test

// W9 UPDATE-COMPOSE (CTO ruling, all W9 items): an update may ship compose files and their
// stack-start helpers through config_paths. Conditions 1 and 2, design w9-1-siem-tls §14.17.
// These are guards: they pass on the base by design, because config_paths already ride the
// signed manifest and the rollback point. They pin that the compose set is no exception.

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

type w9ComposeLive struct{ compose, prepare, overlay, overlayDir string }

func seedW9Compose(t *testing.T, root string) w9ComposeLive {
	t.Helper()
	lv := w9ComposeLive{
		compose:    filepath.Join(root, "opt/amastan/docker-compose.yml"),
		prepare:    filepath.Join(root, "opt/amastan/scripts/appliance/stack-prepare/lib-stack-prepare.sh"),
		overlay:    filepath.Join(root, "opt/amastan/compose/overlays/mgmt-egress.yml"),
		overlayDir: filepath.Join(root, "opt/amastan/compose/overlays"),
	}
	writeFile(t, lv.compose, "services: {old: {}}\n")
	writeFile(t, lv.prepare, "# old prepare\n")
	return lv
}

func w9ComposeBundle(t *testing.T, root string) string {
	t.Helper()
	return buildBundleWithConfigs(t, root, "1.2.0", genKeys(t, t.TempDir()), map[string]string{
		"docker-compose.yml": "services: {old: {}, siem-exporter: {}}\n",
		"scripts/appliance/stack-prepare/lib-stack-prepare.sh": "# new prepare\n",
		"compose/overlays/mgmt-egress.yml":                     "networks: {mgmt-egress: {}}\n",
	})
}

func mustBeW9ComposeN(t *testing.T, lv w9ComposeLive) {
	t.Helper()
	if got := readText(t, lv.compose); got != "services: {old: {}}\n" {
		t.Fatalf("docker-compose.yml %q, want the previous copy", got)
	}
	if got := readText(t, lv.prepare); got != "# old prepare\n" {
		t.Fatalf("lib-stack-prepare.sh %q, want the previous copy", got)
	}
	for _, p := range []string{lv.overlay, lv.overlayDir} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Fatalf("%s (made by the update) left after the rollback: %v", p, err)
		}
	}
}

// Condition 2: the automatic rollback (the health wait times out) restores the previous copies.
func TestW9ComposeFilesRollBackAutomatically(t *testing.T) {
	root := testRoot(t)
	lv := seedW9Compose(t, root)
	if _, err := update.Apply(update.ApplyOptions{BundleDir: w9ComposeBundle(t, root), StartedBy: "test", Deps: timeoutDeps(onN(t, root))}); err == nil {
		t.Fatal("expected the health timeout")
	}
	mustBeW9ComposeN(t, lv)
	mustHaveNoPoint(t)
}

// Condition 2: after a healthy update, a manual rollback restores the previous copies.
func TestW9ComposeFilesRollBackManually(t *testing.T) {
	root := testRoot(t)
	lv := seedW9Compose(t, root)
	task, err := update.Apply(update.ApplyOptions{BundleDir: w9ComposeBundle(t, root), StartedBy: "test", Deps: onN(t, root)})
	if err != nil || task.State != "done" {
		t.Fatalf("apply: %v %+v", err, task)
	}
	if got := readText(t, lv.compose); got != "services: {old: {}, siem-exporter: {}}\n" {
		t.Fatalf("docker-compose.yml %q, want the update's", got)
	}
	if _, err := update.Rollback(update.RollbackOptions{StartedBy: "cli", Deps: baseDeps(t), Reason: "manual"}); err != nil {
		t.Fatal(err)
	}
	mustBeW9ComposeN(t, lv)
}

// Condition 1: the compose files ride the signed manifest. A bundle whose docker-compose.yml was
// changed after signing is refused before anything is installed.
func TestW9ComposeFilesAreCoveredByTheSignature(t *testing.T) {
	root := testRoot(t)
	lv := seedW9Compose(t, root)
	bundle := w9ComposeBundle(t, root)
	writeFile(t, filepath.Join(bundle, "config/docker-compose.yml"), "services: {tampered: {}}\n")
	if _, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "test", Deps: onN(t, root)}); err == nil {
		t.Fatal("a compose file changed after signing was accepted")
	}
	if got := readText(t, lv.compose); got != "services: {old: {}}\n" {
		t.Fatalf("docker-compose.yml %q: written from a refused bundle", got)
	}
}
