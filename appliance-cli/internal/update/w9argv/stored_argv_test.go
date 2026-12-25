// Package w9argv holds the failing tests of ruling W9 UPDATE-ARGV (STORED-ARGV-DRIFT, P2), design
// w9-1-siem-tls §14.17. It is its own test-only package on purpose: before the code,
// update.RebuildCommunityArgv and update.RestoreRuntimeArgv do not exist, so this package does not
// build (that is its failure), while every other test of internal/update still builds and runs.
// With the code these tests move into internal/update.
package w9argv

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

// The argv the base release (7878d1ce, scripts/release/update-base-ref) stored, for SSO on and
// https, rendered by that release's lib-community-compose.sh. Lite lacks lite-ml-pin.yml and both
// lack --profile sso.
const (
	storedLite      = "docker compose -p amastan-community -f docker-compose.yml -f docker-compose.no-gpu.local.yml -f docker-compose.stabilization.yml -f compose/archive/docker-compose.ha-data.yml -f compose/community/appliance-services.yml -f compose/community/appliance-ha-deps.yml -f compose/community/appliance-mail.yml -f compose/community/appliance-scan.yml -f compose/layout/standard.yml -f compose/layout/lite.yml -f compose/packs/lite-pack.yml --profile appliance --profile ha-redundant -f compose/modules/profiles.yml -f third_party/goblin/deploy/appliance/goblin.compose.yml -f compose/modules/goblin.yml -f compose/modules/sidecar-core-deps-standard.yml -f compose/modules/sidecar-runtime-env.yml --profile mod-rbi -f compose/community/appliance-product-profiles.yml -f compose/admin-ui-https.yml"
	storedCommunity = "docker compose -p amastan-community -f docker-compose.yml -f docker-compose.no-gpu.local.yml -f docker-compose.stabilization.yml -f compose/archive/docker-compose.ha-data.yml -f compose/community/appliance-services.yml -f compose/community/appliance-ha-deps.yml -f compose/community/appliance-mail.yml -f compose/community/appliance-scan.yml -f compose/layout/standard.yml -f compose/layout/lite.yml -f compose/packs/community-pack.yml --profile appliance --profile ha-redundant -f compose/modules/profiles.yml -f third_party/goblin/deploy/appliance/goblin.compose.yml -f compose/modules/goblin.yml -f compose/modules/sidecar-core-deps-standard.yml -f compose/modules/sidecar-runtime-env.yml --profile mail --profile mod-ai-edge --profile mod-casb --profile mod-dlp --profile mod-filescan --profile mod-rbi -f compose/community/appliance-product-profiles.yml -f compose/admin-ui-https.yml"
)

// installRoot is this checkout: the fresh image tree of the commit under test.
func installRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for ; dir != "/"; dir = filepath.Dir(dir) {
		if _, err := os.Stat(filepath.Join(dir, "scripts/release/lib-community-compose.sh")); err == nil {
			return dir
		}
	}
	t.Fatal("cannot find the repository root (scripts/release/lib-community-compose.sh)")
	return ""
}

func writeRuntime(t *testing.T, stored string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "runtime.env")
	body := "SWG_COMPOSE_CMD='" + stored + "'\nADMIN_UI_SCHEME='https'\nSWG_SSO_ENABLED='1'\nSWG_MGMT_IP='192.0.2.10'\n"
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func files(argv string) []string {
	w := strings.Fields(argv)
	var out []string
	for i := 0; i+1 < len(w); i++ {
		if w[i] == "-f" {
			out = append(out, w[i+1])
		}
	}
	return out
}

func storedCompose(t *testing.T, path string) string {
	t.Helper()
	env, err := stackenv.ParseDotenv(path)
	if err != nil {
		t.Fatal(err)
	}
	return env["SWG_COMPOSE_CMD"]
}

func checkRebuild(t *testing.T, stored, wizardPack string) {
	root := installRoot(t)
	rt := writeRuntime(t, stored)
	fresh, _, err := stackenv.CommunityComposeAndModulesForSSO(root, wizardPack, "https", "", "1")
	if err != nil {
		t.Fatalf("fresh install argv: %v", err)
	}
	prev, err := update.RebuildCommunityArgv(rt, root)
	if err != nil {
		t.Fatalf("rebuild: %v", err)
	}
	got := storedCompose(t, rt)
	if strings.Join(files(got), " ") != strings.Join(files(fresh), " ") {
		t.Fatalf("file list after the update step\n got  %v\n want %v", files(got), files(fresh))
	}
	if got != fresh {
		t.Fatalf("argv after the update step\n got  %s\n want %s", got, fresh)
	}
	if strings.Contains(got, "mgmt-egress") {
		t.Fatalf("the overlay is never stored (R4g): %s", got)
	}
	if prev.ComposeCmd != stored {
		t.Fatalf("previous line not kept for rollback: %q", prev.ComposeCmd)
	}
	// Rollback restores the old line.
	if err := update.RestoreRuntimeArgv(rt, prev); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if back := storedCompose(t, rt); back != stored {
		t.Fatalf("rollback left\n %s\nwant the old line\n %s", back, stored)
	}
	if mode, _ := os.Stat(rt); mode == nil || mode.Mode().Perm() != 0o600 {
		t.Fatalf("runtime.env mode %v, want 0600 kept", mode)
	}
}

func TestAnUpdatedLiteBoxGetsTheFreshInstallArgv(t *testing.T) {
	if !strings.Contains(strings.Join(files(storedLite), " "), "lite-pack.yml") || strings.Contains(storedLite, "lite-ml-pin.yml") {
		t.Fatal("fixture: the stored lite line must be the old one, without the ML pin")
	}
	checkRebuild(t, storedLite, "community-lite")
}

func TestAnUpdatedCommunityBoxGetsTheFreshInstallArgv(t *testing.T) {
	checkRebuild(t, storedCommunity, "community")
}

// R4i item 5: the rebuild runs the builder with a scrubbed environment (the stored inputs plus
// PATH and REPO only). Nothing in the updater's own process environment may change the argv.
func TestTheRebuildIgnoresTheProcessEnvironment(t *testing.T) {
	root := installRoot(t)
	fresh, _, err := stackenv.CommunityComposeAndModulesForSSO(root, "community-lite", "https", "", "1")
	if err != nil {
		t.Fatalf("fresh install argv: %v", err)
	}
	t.Setenv("AMASTAN_MODULES_REGISTRY", filepath.Join(t.TempDir(), "no-such-registry.json"))
	t.Setenv("AMASTAN_COMMUNITY_MODULES", "core")
	t.Setenv("AMASTAN_COMMUNITY_PACK", "community")
	t.Setenv("ADMIN_UI_SCHEME", "http")
	t.Setenv("SWG_SSO_ENABLED", "0")
	rt := writeRuntime(t, storedLite)
	if _, err := update.RebuildCommunityArgv(rt, root); err != nil {
		t.Fatalf("rebuild under a polluted environment: %v", err)
	}
	if got := storedCompose(t, rt); got != fresh {
		t.Fatalf("the process environment changed the argv\n got  %s\n want %s", got, fresh)
	}
}

// R4i item 3: the rebuild writes runtime.env as its last step, so a failure before that (here the
// builder refuses the stored scheme) leaves the file byte for byte, and undo() has nothing to undo.
func TestAFailedRebuildLeavesRuntimeEnvUnchanged(t *testing.T) {
	root := installRoot(t)
	p := filepath.Join(t.TempDir(), "runtime.env")
	body := "SWG_COMPOSE_CMD='" + storedLite + "'\nADMIN_UI_SCHEME='ftp'\nSWG_SSO_ENABLED='1'\n"
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := update.RebuildCommunityArgv(p, root); err == nil {
		t.Fatal("a stored scheme the builder refuses must fail the rebuild")
	}
	after, err := os.ReadFile(p)
	if err != nil || string(after) != body {
		t.Fatalf("runtime.env changed by a failed rebuild: %v\n%s", err, after)
	}
}

// W9-SEC1 R5 (ledger W9-6 REBASE + Q5, P2): a runtime.env that lost ADMIN_UI_SCHEME is refused, not
// rebuilt as http (which would drop the HTTPS overlay); the file is left byte for byte.
func TestARebuildWithoutTheSchemeIsRefusedAndChangesNothing(t *testing.T) {
	root := installRoot(t)
	p := filepath.Join(t.TempDir(), "runtime.env")
	body := "SWG_COMPOSE_CMD='" + storedCommunity + "'\nSWG_SSO_ENABLED='1'\nSWG_MGMT_IP='192.0.2.10'\n"
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := update.RebuildCommunityArgv(p, root)
	if err == nil || !strings.Contains(err.Error(), "ADMIN_UI_SCHEME is not set in runtime.env; Setup writes it") {
		t.Fatalf("rebuild without ADMIN_UI_SCHEME: %v", err)
	}
	if after, err := os.ReadFile(p); err != nil || string(after) != body {
		t.Fatalf("runtime.env changed: %v\n%s", err, after)
	}
}
