package update_test

// W9-SEC1 R5 (ledger W9-6 REBASE + Q5, P2), through Apply: a stored Community argv with no
// ADMIN_UI_SCHEME in runtime.env stops the update before the restart; runtime.env is left byte for
// byte and the live files the update had installed are put back.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

func TestAnUpdateOnARuntimeEnvWithoutTheSchemeStopsBeforeTheRestart(t *testing.T) {
	root := testRoot(t)
	p := filepath.Join(root, "etc/amastan/runtime.env")
	body := "SWG_COMPOSE_CMD='docker compose -p amastan-community -f docker-compose.yml -f compose/packs/community-pack.yml'\n" +
		"SWG_SSO_ENABLED='0'\nSWG_MGMT_IP='192.0.2.10'\n"
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AMASTAN_RUNTIME_ENV_FORCE", p)
	deps := onN(t, root)
	lf := seedLiveFiles(t, root)
	restarts := 0
	deps.StackRestart = func() error { restarts++; return nil }
	task, err := update.Apply(update.ApplyOptions{BundleDir: configBundle(t, root), StartedBy: "test", Deps: deps})
	if err == nil || task == nil || task.State != "failed" {
		t.Fatalf("apply must fail without ADMIN_UI_SCHEME: %v %+v", err, task)
	}
	if !strings.Contains(err.Error(), "ADMIN_UI_SCHEME is not set in runtime.env; Setup writes it") {
		t.Fatalf("apply error %v: want the scheme refusal", err)
	}
	if restarts != 0 {
		t.Fatalf("the stack restarted %d times", restarts)
	}
	if after, err := os.ReadFile(p); err != nil || string(after) != body {
		t.Fatalf("runtime.env changed: %v\n%s", err, after)
	}
	mustBeN(t, root, lf)
}
