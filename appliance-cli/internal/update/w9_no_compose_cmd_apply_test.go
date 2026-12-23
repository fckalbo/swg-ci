package update_test

// Ruling W9-1 NO-COMPOSE-CMD, through Apply: with the egress on (the host firewall's egress state
// file present under the live root, see w9_no_compose_cmd_internal_test.go) a runtime.env without
// SWG_COMPOSE_CMD stops the update before compose up (no StackRestart), and the live files the
// update had installed are put back. With the switch not on and no stored argv the same box
// updates as before (the existing Apply tests keep their fixtures; this is the explicit case).

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

func forceRuntimeEnvWithoutComposeCmd(t *testing.T, root string) {
	t.Helper()
	p := filepath.Join(root, "etc/amastan/runtime.env")
	if err := os.WriteFile(p, []byte("ADMIN_UI_SCHEME='https'\nSWG_MGMT_IP='192.0.2.10'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AMASTAN_RUNTIME_ENV_FORCE", p)
}

func TestApplyStopsBeforeComposeUpWithoutComposeCmdWhenEgressOn(t *testing.T) {
	root := testRoot(t)
	forceRuntimeEnvWithoutComposeCmd(t, root)
	state := filepath.Join(root, "run/amastan/egress/mgmt-egress.json")
	if err := os.MkdirAll(filepath.Dir(state), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(state, []byte(`{"state": "ready"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	deps := onN(t, root)
	lf := seedLiveFiles(t, root)
	restarts := 0
	deps.StackRestart = func() error { restarts++; return nil }
	task, err := update.Apply(update.ApplyOptions{BundleDir: configBundle(t, root), StartedBy: "test", Deps: deps})
	if err == nil || task == nil || task.State != "failed" {
		t.Fatalf("apply must fail without SWG_COMPOSE_CMD while the egress switch is on: %v %+v", err, task)
	}
	if restarts != 0 {
		t.Fatalf("compose up ran %d times without a compose argv", restarts)
	}
	mustBeN(t, root, lf)
	mustKeepNMinus(t)
	mustHaveNoPoint(t)
}

func TestApplyWithoutComposeCmdStillUpdatesWhenEgressOffAndNoStoredArgv(t *testing.T) {
	root := testRoot(t)
	forceRuntimeEnvWithoutComposeCmd(t, root) // no egress state file under root
	deps := onN(t, root)
	lf := seedLiveFiles(t, root)
	task, err := update.Apply(update.ApplyOptions{BundleDir: configBundle(t, root), StartedBy: "test", Deps: deps})
	if err != nil || task.State != "done" {
		t.Fatalf("apply: %v %+v", err, task)
	}
	mustBeNext(t, lf)
}
