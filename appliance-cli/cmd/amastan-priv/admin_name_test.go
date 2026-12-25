package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

func adminNameRoot(t *testing.T, setupDone bool) (root, dotenv, runtime string) {
	t.Helper()
	root = livePrivTestRoot(t)
	for _, d := range []string{"etc/amastan", "opt/amastan"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	dotenv = filepath.Join(root, "opt/amastan/.env")
	runtime = filepath.Join(root, "etc/amastan/runtime.env")
	if err := os.WriteFile(dotenv, []byte("REDIS_PASSWORD='keep-me'\nSWG_ADMIN_FQDN='old.example.test'\nSWG_MGMT_IP='10.0.2.15'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(runtime, []byte("SWG_ADMIN_FQDN='old.example.test'\nSWG_COMPOSE_CMD='docker compose -p amastan'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if setupDone {
		if err := os.WriteFile(filepath.Join(root, "etc/amastan/setup.done"), []byte("ok\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root, dotenv, runtime
}

func readEnv(t *testing.T, path string) stackenv.SecretVars {
	t.Helper()
	v, err := stackenv.ParseDotenv(path)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestAdminNameSetSavesTheNameAndRestartsTheStack(t *testing.T) {
	restoreEnvAfterRun(t)
	root, dotenv, runtime := adminNameRoot(t, true)
	restarts := 0
	testStackRestarter = func() error { restarts++; return nil }
	t.Cleanup(func() { testStackRestarter = nil })
	if code := run([]string{"admin-name-set", "SWG.Corp.Example."}); code != 0 {
		body, _ := os.ReadFile(filepath.Join(root, "priv.log"))
		t.Fatalf("code=%d\n%s", code, body)
	}
	if got := readEnv(t, dotenv); got["SWG_ADMIN_FQDN"] != "swg.corp.example" || got["REDIS_PASSWORD"] != "keep-me" || got["SWG_MGMT_IP"] != "10.0.2.15" {
		t.Fatalf(".env after set: %v", got)
	}
	if got := readEnv(t, runtime); got["SWG_ADMIN_FQDN"] != "swg.corp.example" || got["SWG_COMPOSE_CMD"] != "docker compose -p amastan" {
		t.Fatalf("runtime.env after set: %v", got)
	}
	if st, _ := os.Stat(dotenv); st.Mode().Perm() != 0o600 {
		t.Fatalf(".env mode %v", st.Mode().Perm())
	}
	if restarts != 1 {
		t.Fatalf("restarts=%d", restarts)
	}
}

func TestAdminNameSetDashRemovesTheName(t *testing.T) {
	restoreEnvAfterRun(t)
	_, dotenv, runtime := adminNameRoot(t, true)
	testStackRestarter = func() error { return nil }
	t.Cleanup(func() { testStackRestarter = nil })
	if code := run([]string{"admin-name-set", "-"}); code != 0 {
		t.Fatalf("code=%d", code)
	}
	if got := readEnv(t, dotenv); got["SWG_ADMIN_FQDN"] != "" || got["REDIS_PASSWORD"] != "keep-me" {
		t.Fatalf(".env after clear: %v", got)
	}
	if body, _ := os.ReadFile(dotenv); strings.Contains(string(body), "SWG_ADMIN_FQDN") {
		t.Fatalf(".env still names the Admin UI:\n%s", body)
	}
	if got := readEnv(t, runtime); got["SWG_ADMIN_FQDN"] != "" {
		t.Fatalf("runtime.env after clear: %v", got)
	}
}

func TestAdminNameSetRefusesBeforeSetupAndBadNames(t *testing.T) {
	restoreEnvAfterRun(t)
	_, dotenv, _ := adminNameRoot(t, false)
	testStackRestarter = func() error { t.Error("restart before Setup"); return nil }
	t.Cleanup(func() { testStackRestarter = nil })
	if code := run([]string{"admin-name-set", "swg"}); code == 0 {
		t.Fatal("admin-name-set ran before Setup finished")
	}
	for _, bad := range []string{"", "swg..x", "-swg", "swg_1", "a b", "x;reboot"} {
		if code := run([]string{"admin-name-set", bad}); code != 2 {
			t.Fatalf("bad name %q: code %d, want 2", bad, code)
		}
	}
	if got := readEnv(t, dotenv); got["SWG_ADMIN_FQDN"] != "old.example.test" {
		t.Fatalf(".env changed: %v", got)
	}
}

func TestAdminNameSetReportsAFailedRestart(t *testing.T) {
	restoreEnvAfterRun(t)
	root, _, _ := adminNameRoot(t, true)
	testStackRestarter = func() error { return errors.New("keycloak unhealthy") }
	t.Cleanup(func() { testStackRestarter = nil })
	if code := run([]string{"admin-name-set", "swg"}); code != 1 {
		t.Fatalf("code=%d", code)
	}
	body, _ := os.ReadFile(filepath.Join(root, "priv.log"))
	if !strings.Contains(string(body), "name saved, but the restart failed: keycloak unhealthy") {
		t.Fatalf("audit log:\n%s", body)
	}
}
