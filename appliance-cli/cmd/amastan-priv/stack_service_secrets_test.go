package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

// serviceSecretsLiveRoot is a test live root with an install root that has no secrets/ yet
// (a new install), and a stack .env holding made-up values when dotenv is not empty.
func serviceSecretsLiveRoot(t *testing.T, setupDone bool, dotenv string) (opt string) {
	t.Helper()
	dir := t.TempDir()
	marker := filepath.Join(dir, "marker")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	liveRoot := filepath.Join(dir, "root")
	etc := filepath.Join(liveRoot, "etc", "amastan")
	opt = filepath.Join(liveRoot, "opt", "amastan")
	for _, d := range []string{etc, opt} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if setupDone {
		if err := os.WriteFile(filepath.Join(etc, "setup.done"), []byte("ok\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if dotenv != "" {
		if err := os.WriteFile(filepath.Join(opt, ".env"), []byte(dotenv), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("AMASTAN_PRIV_LIVE_ROOT", liveRoot)
	if got := stackenv.InstallRoot(); got != opt {
		t.Fatalf("install root %q, want the test live root %q", got, opt)
	}
	return opt
}

func assertServiceSecretsMatchDotenv(t *testing.T, opt string) {
	t.Helper()
	env, err := stackenv.ParseDotenv(filepath.Join(opt, ".env"))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range stackenv.ServiceSecretFiles {
		path := filepath.Join(stackenv.ServiceSecretsDir(opt), f.Name)
		st, err := os.Lstat(path)
		if err != nil {
			t.Fatalf("%s is not there after the verb: %v", f.Name, err)
		}
		if !st.Mode().IsRegular() || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v, want a regular file 0600", f.Name, st.Mode())
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		body := string(b)
		for _, k := range f.Keys {
			line := k + "=" + env[k] + "\n"
			if has := strings.Contains(body, line); has != (strings.TrimSpace(env[k]) != "") {
				t.Errorf("%s: line for %s present=%v, but the .env value is set=%v", f.Name, k, has, env[k] != "")
			}
		}
	}
}

// Setup: stack-dotenv-install leaves the three files in place, from the .env it installed.
func TestStackDotenvInstallWritesServiceSecrets(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not available (JWT keypair)")
	}
	// A second apply: the stack .env of the first one is on disk and its generated secrets are kept.
	opt := serviceSecretsLiveRoot(t, false,
		"CERT_ROTATOR_API_TOKEN='fixture-rotator-token'\n"+
			"MONGODB_ROOT_PASSWORD='fixture-mongo-pw'\n"+
			"MONGODB_ROOT_USER='fixture_admin'\n"+
			"AUDIT_CHAIN_SIGNING_KEY='fixture-audit-key'\n"+
			"REDIS_PASSWORD='fixture-redis'\n")
	if _, err := os.Stat(stackenv.ServiceSecretsDir(opt)); err == nil {
		t.Fatal("the test install root must start without secrets/")
	}
	// A missing staging file parses as no variables (the verb then adds the appliance id).
	if err := liveStackDotenvInstall("/run/amastan/amastan-priv-service-secrets-test.missing"); err != nil {
		t.Fatal(err)
	}
	assertServiceSecretsMatchDotenv(t, opt)
	rot, _ := os.ReadFile(filepath.Join(stackenv.ServiceSecretsDir(opt), "cert-rotator.env"))
	if string(rot) != "CERT_ROTATOR_API_TOKEN=fixture-rotator-token\n" {
		t.Fatal("secrets/cert-rotator.env does not hold the token of the installed .env")
	}
	side, _ := os.ReadFile(filepath.Join(stackenv.ServiceSecretsDir(opt), "sidecar.env"))
	if strings.Contains(string(side), "REDIS_PASSWORD") || strings.Contains(string(side), "SWG_APPLIANCE_ID") {
		t.Fatal("secrets/sidecar.env holds a key that is not in its mapping")
	}
}

// A first apply on a new install: no .env, no secrets/. The files exist afterwards.
func TestStackDotenvInstallCreatesServiceSecretsOnANewInstall(t *testing.T) {
	if _, err := exec.LookPath("openssl"); err != nil {
		t.Skip("openssl not available (JWT keypair)")
	}
	opt := serviceSecretsLiveRoot(t, false, "")
	if err := liveStackDotenvInstall("/run/amastan/amastan-priv-service-secrets-test.missing"); err != nil {
		t.Fatal(err)
	}
	assertServiceSecretsMatchDotenv(t, opt)
}

func TestStackDotenvInstallFailsWhenServiceSecretsCannotBeWritten(t *testing.T) {
	opt := serviceSecretsLiveRoot(t, false, "CERT_ROTATOR_API_TOKEN='fixture-rotator-token'\n")
	// secrets is a file: the directory cannot be used.
	if err := os.WriteFile(stackenv.ServiceSecretsDir(opt), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := liveStackDotenvInstall("/run/amastan/amastan-priv-service-secrets-test.missing")
	if err == nil || !strings.Contains(err.Error(), "service secrets") {
		t.Fatalf("stack-dotenv-install must fail when the service files cannot be written, got %v", err)
	}
	if strings.Contains(err.Error(), "fixture-rotator-token") {
		t.Fatalf("the error carries a value: %v", err)
	}
}

// Upgrade: an appliance installed before the per-service files existed gets them from
// stack-dotenv-merge-missing, with the keys that verb has just added.
func TestStackDotenvMergeMissingWritesServiceSecrets(t *testing.T) {
	opt := serviceSecretsLiveRoot(t, true,
		"REDIS_PASSWORD=fixture-redis\nMONGODB_ROOT_PASSWORD=fixture-mongo-pw\nMONGODB_ROOT_USER=fixture_admin\n"+
			"ENVIRONMENT=production\nSWG_MGMT_IP=10.0.0.1\nSWG_DATA_IP=10.0.0.2\n")
	if err := liveStackDotenvMergeMissing(); err != nil {
		t.Fatal(err)
	}
	assertServiceSecretsMatchDotenv(t, opt)
	env, _ := stackenv.ParseDotenv(filepath.Join(opt, ".env"))
	if env["CERT_ROTATOR_API_TOKEN"] == "" || env["AUDIT_CHAIN_SIGNING_KEY"] == "" {
		t.Fatal("merge-missing did not add the generated keys")
	}
	mongo, _ := os.ReadFile(filepath.Join(stackenv.ServiceSecretsDir(opt), "mongodb.env"))
	wantMongo := "MONGODB_ROOT_PASSWORD=fixture-mongo-pw\nMONGODB_ROOT_USER=fixture_admin\n"
	// W3-K r4: then the content workers' account passwords merge-missing has just minted.
	for _, k := range []string{"MONGODB_DLP_ENGINE_PASSWORD", "MONGODB_DLP_WORKER_PASSWORD",
		"MONGODB_SAAS_POSTURE_WORKER_PASSWORD", "MONGODB_MAIL_ENGINE_PASSWORD",
		"MONGODB_SIEM_EXPORTER_PASSWORD"} { // W9-1 (ruling SECRETS-PIN)
		if len(env[k]) != 44 {
			t.Fatalf("merge-missing did not add %s", k)
		}
		wantMongo += k + "=" + env[k] + "\n"
	}
	if string(mongo) != wantMongo {
		t.Fatal("secrets/mongodb.env does not hold the existing .env values")
	}

	// Nothing left to add: the files are still written (one was lost, one is stale).
	rot := filepath.Join(stackenv.ServiceSecretsDir(opt), "cert-rotator.env")
	if err := os.Remove(filepath.Join(stackenv.ServiceSecretsDir(opt), "sidecar.env")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rot, []byte("CERT_ROTATOR_API_TOKEN=fixture-stale\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(opt, ".env"))
	if err := liveStackDotenvMergeMissing(); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(filepath.Join(opt, ".env")); string(after) != string(before) {
		t.Fatal("a second merge-missing changed the .env")
	}
	assertServiceSecretsMatchDotenv(t, opt)
	if b, _ := os.ReadFile(rot); strings.Contains(string(b), "fixture-stale") {
		t.Fatal("a stale secrets/cert-rotator.env was kept")
	}
}

func TestStackDotenvMergeMissingFailsWhenServiceSecretsCannotBeWritten(t *testing.T) {
	opt := serviceSecretsLiveRoot(t, true, "ENVIRONMENT=production\n")
	elsewhere := t.TempDir()
	if err := os.Symlink(elsewhere, stackenv.ServiceSecretsDir(opt)); err != nil {
		t.Fatal(err)
	}
	err := liveStackDotenvMergeMissing()
	if err == nil || !strings.Contains(err.Error(), "service secrets") {
		t.Fatalf("stack-dotenv-merge-missing must fail when the service files cannot be written, got %v", err)
	}
	if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
		t.Fatal("files were written through a linked secrets directory")
	}
}

// W2-L order: the missing generated secrets and the upgrade default (SWG_SSO_ENABLED=1, once)
// are in the .env before the per-service files are written from it. An appliance that
// pre-dates Keycloak on PostgreSQL gets its database password in secrets/keycloak.env and
// secrets/keycloak-db.env in the same call that mints it.
func TestStackDotenvMergeMissingWritesKeycloakFilesAfterTheMergeAndTheUpgradeDefault(t *testing.T) {
	opt := serviceSecretsLiveRoot(t, true,
		"REDIS_PASSWORD=fixture-redis\nKEYCLOAK_ADMIN_USER=admin\nKEYCLOAK_ADMIN_PASSWORD=fixture-admin-pw\n"+
			"ENVIRONMENT=production\nSWG_MGMT_IP=10.0.0.1\nSWG_DATA_IP=10.0.0.2\n")
	if err := liveStackDotenvMergeMissing(); err != nil {
		t.Fatal(err)
	}
	env, err := stackenv.ParseDotenv(filepath.Join(opt, ".env"))
	if err != nil {
		t.Fatal(err)
	}
	if env["SWG_SSO_ENABLED"] != "1" {
		t.Fatalf("upgrade default: SWG_SSO_ENABLED=%q, want 1", env["SWG_SSO_ENABLED"])
	}
	dbPW := env["KEYCLOAK_DB_PASSWORD"]
	if dbPW == "" {
		t.Fatal("merge-missing did not mint KEYCLOAK_DB_PASSWORD")
	}
	assertServiceSecretsMatchDotenv(t, opt)
	kc, _ := os.ReadFile(filepath.Join(stackenv.ServiceSecretsDir(opt), "keycloak.env"))
	for _, line := range []string{
		"KEYCLOAK_ADMIN_PASSWORD=fixture-admin-pw\n",
		"KEYCLOAK_DB_PASSWORD=" + dbPW + "\n",
		"KC_DB_PASSWORD=" + dbPW + "\n",
		"KC_BOOTSTRAP_ADMIN_PASSWORD=fixture-admin-pw\n",
		"KEYCLOAK_ADMIN=admin\n",
	} {
		if !strings.Contains(string(kc), line) {
			t.Errorf("secrets/keycloak.env lacks the line for %s", strings.SplitN(line, "=", 2)[0])
		}
	}
	db, _ := os.ReadFile(filepath.Join(stackenv.ServiceSecretsDir(opt), "keycloak-db.env"))
	// The database user is not a setting: compose fixes it, the file carries the password only.
	if string(db) != "KEYCLOAK_DB_PASSWORD="+dbPW+"\nPOSTGRES_PASSWORD="+dbPW+"\n" {
		t.Error("secrets/keycloak-db.env does not hold the minted database password under the names PostgreSQL reads")
	}
	for _, name := range []string{"sidecar.env", "cert-rotator.env", "mongodb.env"} {
		b, _ := os.ReadFile(filepath.Join(stackenv.ServiceSecretsDir(opt), name))
		if strings.Contains(string(b), dbPW) || strings.Contains(string(b), "fixture-admin-pw") {
			t.Errorf("secrets/%s holds a Keycloak secret", name)
		}
	}

	// A second start changes nothing: one SWG_SSO_ENABLED line, same password, same files.
	before, _ := os.ReadFile(filepath.Join(opt, ".env"))
	if err := liveStackDotenvMergeMissing(); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(filepath.Join(opt, ".env"))
	if string(after) != string(before) || strings.Count(string(after), "SWG_SSO_ENABLED=") != 1 {
		t.Fatal("a second merge-missing changed the .env")
	}
	// An admin who switched SSO off keeps it off (the default never overwrites a line).
	off := strings.Replace(string(after), "SWG_SSO_ENABLED='1'", "SWG_SSO_ENABLED='0'", 1)
	if off == string(after) {
		t.Fatal("test setup: SWG_SSO_ENABLED line not found in the form Setup writes")
	}
	if err := os.WriteFile(filepath.Join(opt, ".env"), []byte(off), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := liveStackDotenvMergeMissing(); err != nil {
		t.Fatal(err)
	}
	if env, _ := stackenv.ParseDotenv(filepath.Join(opt, ".env")); env["SWG_SSO_ENABLED"] != "0" {
		t.Fatalf("SWG_SSO_ENABLED=0 was changed to %q", env["SWG_SSO_ENABLED"])
	}
}
