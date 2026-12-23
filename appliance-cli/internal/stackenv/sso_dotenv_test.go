package stackenv

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

type ssoDotenvCase struct {
	Name    string `json:"name"`
	Dotenv  string `json:"dotenv"`
	Present bool   `json:"present"`
	Value   string `json:"value"`
	On      bool   `json:"on"`
}

func loadSSODotenvCases(t *testing.T) []ssoDotenvCase {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", "sso_dotenv_cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []ssoDotenvCase
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) < 10 {
		t.Fatalf("only %d cases in the shared table", len(cases))
	}
	return cases
}

// The table is shared with the bash reader (tests/scripts/test_w2_l_rereview_round3.py feeds the
// same file to scripts/appliance/lib-sso-enabled.sh and to prep_ensure_upgrade_defaults): what
// "present" means, which line wins and what the value is must be the same in both languages.
func TestSSODotenvCasesTable(t *testing.T) {
	for _, c := range loadSSODotenvCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), ".env")
			if err := os.WriteFile(path, []byte(c.Dotenv), 0o600); err != nil {
				t.Fatal(err)
			}
			vars, err := ParseDotenv(path)
			if err != nil {
				t.Fatal(err)
			}
			value, present := vars[SSOEnabledKey]
			if present != c.Present || SSOEnabledKeyPresent(vars) != c.Present {
				t.Fatalf("present=%v, want %v", present, c.Present)
			}
			if value != c.Value {
				t.Fatalf("value=%q, want %q", value, c.Value)
			}
			if on, _ := ParseSSOEnabled(value); on != c.On {
				t.Fatalf("on=%v, want %v", on, c.On)
			}

			// The upgrade default is added when, and only when, the key is absent.
			added, _, err := EnsureUpgradeDefaults(path)
			if err != nil {
				t.Fatal(err)
			}
			gotAdded := false
			for _, k := range added {
				gotAdded = gotAdded || k == SSOEnabledKey
			}
			if gotAdded == c.Present {
				t.Fatalf("upgrade default added=%v for a key that is present=%v", gotAdded, c.Present)
			}
			after, err := ParseDotenv(path)
			if err != nil {
				t.Fatal(err)
			}
			want := c.Value
			if !c.Present {
				want = "1"
			}
			if got, ok := after[SSOEnabledKey]; !ok || got != want {
				t.Fatalf("after the upgrade default: %q (present=%v), want %q", got, ok, want)
			}
			if c.Present {
				if b, _ := os.ReadFile(path); string(b) != c.Dotenv {
					t.Fatal("the upgrade default rewrote a .env that already has the key")
				}
			}
		})
	}
}

func writeDotenvFixture(t *testing.T, root, body string, mode os.FileMode) string {
	t.Helper()
	path := ProjectDotenvPath(root)
	if err := os.WriteFile(path, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	return path
}

func rootEntryNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names
}

func TestSetSSOEnabledInDotenvMissingFileIsAnError(t *testing.T) {
	root := t.TempDir()
	err := SetSSOEnabledInDotenvAt(root, ProjectDotenvPath(root), "1")
	if err == nil {
		t.Fatal("a missing stack .env must be an error, not a new file with one key")
	}
	if !strings.Contains(err.Error(), "missing") || !strings.Contains(err.Error(), SSOEnabledKey) {
		t.Fatalf("error does not say what is missing: %v", err)
	}
	if names := rootEntryNames(t, root); len(names) != 0 {
		t.Fatalf("something was created in the install root: %v", names)
	}
}

func TestSetSSOEnabledInDotenvRewritesAtomicallyWithBackup(t *testing.T) {
	root := t.TempDir()
	before := "REDIS_PASSWORD='fixture-redis'\nSWG_SSO_ENABLED='0'\nZZ_LAST=fixture last\n"
	path := writeDotenvFixture(t, root, before, 0o640)
	stBefore, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	if err := SetSSOEnabledInDotenvAt(root, path, "1"); err != nil {
		t.Fatal(err)
	}

	got, err := ParseDotenv(path)
	if err != nil {
		t.Fatal(err)
	}
	want := SecretVars{"REDIS_PASSWORD": "fixture-redis", "SWG_SSO_ENABLED": "1", "ZZ_LAST": "fixture last"}
	if len(got) != len(want) {
		t.Fatalf("keys after the rewrite: %v", sortedKeys(got))
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%s changed", k)
		}
	}
	stAfter, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if stAfter.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v, want the mode of the file it replaces (0640)", stAfter.Mode().Perm())
	}
	if os.SameFile(stBefore, stAfter) {
		t.Fatal("the .env was written in place: want a new file renamed over the old one")
	}
	// The backup the other .env writers use holds the previous file.
	prev, err := os.ReadFile(DotenvPrevPath(root))
	if err != nil {
		t.Fatalf("no backup of the previous .env: %v", err)
	}
	if string(prev) != before {
		t.Fatal("the backup is not the previous .env")
	}
	if names := rootEntryNames(t, root); strings.Join(names, " ") != ".env .env.prev" {
		t.Fatalf("left in the install root: %v", names)
	}

	// Same value again: nothing is rewritten, the backup is not replaced by the new file.
	stA, _ := os.Stat(path)
	if err := SetSSOEnabledInDotenvAt(root, path, "1"); err != nil {
		t.Fatal(err)
	}
	stB, _ := os.Stat(path)
	if !os.SameFile(stA, stB) {
		t.Fatal("an unchanged value rewrote the .env")
	}
	if prev2, _ := os.ReadFile(DotenvPrevPath(root)); string(prev2) != before {
		t.Fatal("an unchanged value replaced the backup")
	}
}

// A write that fails half-way: the first keys are already in the temporary file when a value
// the .env writer refuses (a single quote) stops it. The stack .env must be the old one, byte
// for byte, and no temporary file may stay.
func TestSetSSOEnabledInDotenvFailingHalfWayLeavesTheOldFile(t *testing.T) {
	root := t.TempDir()
	// Sorted, the writer reaches AAA_FIRST and SWG_SSO_ENABLED before the value it refuses.
	before := "AAA_FIRST=fixture-first\nSWG_SSO_ENABLED=0\nZZ_LAST=\"fixture it's last\"\n"
	path := writeDotenvFixture(t, root, before, 0o600)
	stBefore, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if vars, _ := ParseDotenv(path); vars["ZZ_LAST"] != "fixture it's last" {
		t.Fatalf("fixture: ZZ_LAST parsed as %q", vars["ZZ_LAST"])
	}

	err = SetSSOEnabledInDotenvAt(root, path, "1")
	if err == nil {
		t.Fatal("the write was expected to fail on the value with a single quote")
	}
	if !strings.Contains(err.Error(), "ZZ_LAST") {
		t.Fatalf("the failure is not the half-way one this test is about: %v", err)
	}
	if strings.Contains(err.Error(), "it's") {
		t.Fatal("the error prints the value")
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after) != before {
		t.Fatalf("the stack .env changed although the write failed:\n%s", after)
	}
	stAfter, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !os.SameFile(stBefore, stAfter) {
		t.Fatal("the stack .env was replaced although the write failed")
	}
	for _, name := range rootEntryNames(t, root) {
		if name != ".env" && name != ".env.prev" {
			t.Fatalf("a temporary file was left: %s", name)
		}
	}
	if prev, err := os.ReadFile(DotenvPrevPath(root)); err == nil && string(prev) != before {
		t.Fatal("the backup is not the old .env")
	}
}

// RewriteDotenvAtomic itself: the same guarantees, without the switch around it.
func TestRewriteDotenvAtomicNeverCreatesAndNeverLeavesHalfAFile(t *testing.T) {
	root := t.TempDir()
	path := ProjectDotenvPath(root)
	if err := RewriteDotenvAtomic(path, SecretVars{"A": "1"}); err == nil {
		t.Fatal("a missing file must be an error")
	}
	if names := rootEntryNames(t, root); len(names) != 0 {
		t.Fatalf("created: %v", names)
	}
	writeDotenvFixture(t, root, "A=old\n", 0o600)
	if err := RewriteDotenvAtomic(path, SecretVars{"A": "new", "B": "it's"}); err == nil {
		t.Fatal("expected the encoder to refuse the single quote")
	}
	if b, _ := os.ReadFile(path); string(b) != "A=old\n" {
		t.Fatalf("old file changed: %q", b)
	}
	if names := rootEntryNames(t, root); strings.Join(names, " ") != ".env" {
		t.Fatalf("left behind: %v", names)
	}
}

// The keys of a stack .env written by Setup before the Keycloak task (W2-L): what
// GenerateSecrets set on programme/r1.1.0, plus the admin password hash Setup adds.
var dotenvKeysBeforeKeycloakTask = []string{
	"REDIS_PASSWORD", "MONGODB_ROOT_USER", "MONGODB_ROOT_PASSWORD",
	"KEYCLOAK_ADMIN_USER", "KEYCLOAK_ADMIN_PASSWORD",
	"MINIO_ROOT_USER", "MINIO_ROOT_PASSWORD", "GF_SECURITY_ADMIN_PASSWORD",
	"DLP_ENGINE_INTERNAL_TOKEN", "MAIL_ENGINE_TOKEN",
	"AI_GUARD_INTERNAL_TOKEN", "AI_GUARD_REDIS_PASSWORD", "AI_DRILL_KEY",
	"CERT_ROTATOR_API_TOKEN", "AUDIT_CHAIN_SIGNING_KEY",
	"ENVIRONMENT", "SWG_APPLIANCE_MODE", "SWG_MGMT_IP", "SWG_DATA_IP",
	"ADMIN_PASSWORD_HASH",
}

func missingRequiredKeys(vars SecretVars) []string {
	var missing []string
	for _, k := range RequiredDotenvKeys {
		if strings.TrimSpace(vars[k]) == "" {
			missing = append(missing, k)
		}
	}
	return missing
}

// No required key that nothing can add: each one is either in an .env from before the task or
// is added by one of the two upgrade steps of stack start (merge-missing, upgrade defaults).
func TestEveryRequiredKeyIsOldOrAddedByAnUpgradeStep(t *testing.T) {
	old := map[string]bool{}
	for _, k := range dotenvKeysBeforeKeycloakTask {
		old[k] = true
	}
	addable := map[string]bool{}
	for _, k := range GeneratedSecretKeys {
		addable[k] = true
	}
	for k := range UpgradeDefaultKeys {
		addable[k] = true
	}
	for _, k := range RequiredDotenvKeys {
		if !old[k] && !addable[k] {
			t.Errorf("%s is required, is not in an .env from before the task, and no upgrade step adds it", k)
		}
	}
	for _, k := range []string{"KEYCLOAK_DB_USER", "POSTGRES_USER"} {
		for _, r := range RequiredDotenvKeys {
			if r == k {
				t.Errorf("%s is required, but it is a setting that does nothing", k)
			}
		}
	}
}

func TestDotenvFromBeforeTheKeycloakTaskPassesTheRequiredKeyCheckAfterTheUpgradeSteps(t *testing.T) {
	root := t.TempDir()
	old := SecretVars{}
	for _, k := range dotenvKeysBeforeKeycloakTask {
		old[k] = "fixture-" + strings.ToLower(k)
	}
	old["SWG_MGMT_IP"], old["SWG_DATA_IP"] = "192.0.2.10", "192.0.2.11"
	old["ENVIRONMENT"], old["SWG_APPLIANCE_MODE"] = "production", "1"
	path := ProjectDotenvPath(root)
	if err := WriteStagingDotenv(path, old); err != nil {
		t.Fatal(err)
	}
	// Before the upgrade steps, the Keycloak keys added after that baseline are missing.
	// W3-K r4 adds the content workers' Mongo account passwords to both lists.
	const addedAfterBaseline = "KEYCLOAK_DB_PASSWORD KEYCLOAK_DIRECTORY_CLIENT_SECRET " +
		"MONGODB_DLP_ENGINE_PASSWORD MONGODB_DLP_WORKER_PASSWORD MONGODB_SAAS_POSTURE_WORKER_PASSWORD MONGODB_MAIL_ENGINE_PASSWORD" +
		" MONGODB_SIEM_EXPORTER_PASSWORD" // W9-1 (ruling SECRETS-PIN)
	if missing := missingRequiredKeys(old); strings.Join(missing, " ") != addedAfterBaseline {
		t.Fatalf("missing before the upgrade steps: %v", missing)
	}

	added, _, err := MergeMissingGeneratedSecrets(path, "192.0.2.10", "192.0.2.11")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(added, " ") != addedAfterBaseline {
		t.Fatalf("merge-missing added %v, want Keycloak DB password, directory client secret and the content Mongo account passwords", added)
	}
	defaults, _, err := EnsureUpgradeDefaults(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(defaults, " ") != SSOEnabledKey {
		t.Fatalf("upgrade defaults added %v", defaults)
	}

	up, err := ParseDotenv(path)
	if err != nil {
		t.Fatal(err)
	}
	if missing := missingRequiredKeys(up); len(missing) != 0 {
		t.Fatalf("an upgraded appliance fails the required-key check: %v", missing)
	}
	for k, v := range old {
		if up[k] != v {
			t.Errorf("an upgrade step changed %s", k)
		}
	}
	if up[SSOEnabledKey] != "1" {
		t.Fatalf("%s=%q after the upgrade default, want 1 (Keycloak always ran before)", SSOEnabledKey, up[SSOEnabledKey])
	}
	if _, ok := up["KEYCLOAK_DB_USER"]; ok {
		t.Fatal("an upgrade step added KEYCLOAK_DB_USER, a key nothing reads")
	}

	// And the per-service files can be written from it: Keycloak gets the new database
	// password and the admin name the appliance always had.
	if err := WriteServiceSecretsFromDotenv(root, path); err != nil {
		t.Fatal(err)
	}
	kc, err := ParseDotenv(filepath.Join(ServiceSecretsDir(root), "keycloak.env"))
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]string{
		"KC_DB_PASSWORD":              up["KEYCLOAK_DB_PASSWORD"],
		"KC_BOOTSTRAP_ADMIN_PASSWORD": up["KEYCLOAK_ADMIN_PASSWORD"],
		"KEYCLOAK_ADMIN":              up["KEYCLOAK_ADMIN_USER"],
		"KC_BOOTSTRAP_ADMIN_USERNAME": up["KEYCLOAK_ADMIN_USER"],
	} {
		if kc[key] == "" || kc[key] != want {
			t.Errorf("secrets/keycloak.env: %s is not what the upgraded .env gives", key)
		}
	}
	db, err := ParseDotenv(filepath.Join(ServiceSecretsDir(root), "keycloak-db.env"))
	if err != nil {
		t.Fatal(err)
	}
	if db["POSTGRES_PASSWORD"] == "" || db["POSTGRES_PASSWORD"] != up["KEYCLOAK_DB_PASSWORD"] {
		t.Error("secrets/keycloak-db.env: POSTGRES_PASSWORD is not the upgraded database password")
	}
}

// The same upgrade, proved by the compose files themselves (docker compose config): the
// upgraded .env, with the switch the upgrade default wrote (on), validates the three
// Keycloak services.
func TestDotenvFromBeforeTheKeycloakTaskValidatesComposeAfterTheUpgradeSteps(t *testing.T) {
	repo, err := FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	AssertRepoDotenvAbsent(t, repo)
	installRoot := LinkInstallRootForTest(t, repo)
	gen, _ := prepareCommunityComposeEnv(t, installRoot, "community-lite")
	old := SecretVars{}
	for k, v := range gen {
		old[k] = v
	}
	delete(old, "KEYCLOAK_DB_PASSWORD")
	delete(old, SSOEnabledKey)
	envFile := filepath.Join(t.TempDir(), ".env")
	if err := WriteStagingDotenv(envFile, old); err != nil {
		t.Fatal(err)
	}
	if _, _, err := MergeMissingGeneratedSecrets(envFile, "192.0.2.10", "192.0.2.11"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := EnsureUpgradeDefaults(envFile); err != nil {
		t.Fatal(err)
	}
	up, err := ParseDotenv(envFile)
	if err != nil {
		t.Fatal(err)
	}
	if missing := missingRequiredKeys(up); len(missing) != 0 {
		t.Fatalf("required keys missing after the upgrade steps: %v", missing)
	}
	if err := WriteServiceSecretsFromDotenv(installRoot, envFile); err != nil {
		t.Fatal(err)
	}
	cmd, _, err := CommunityComposeAndModulesForSSO(installRoot, "community-lite", "https", "", up[SSOEnabledKey])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cmd, "--profile sso") {
		t.Fatalf("the upgraded switch (on) did not put the sso profile in the command: %s", cmd)
	}
	if err := ValidateComposeConfig(installRoot, cmd, envFile); err != nil {
		t.Fatalf("an upgraded appliance fails compose validation: %v", err)
	}
	j, err := ComposeConfigJSON(installRoot, cmd, envFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, svc := range []string{"keycloak", "keycloak-db", "keycloak-init"} {
		ok, err := composeJSONHasService(j, svc)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			t.Errorf("the upgraded appliance (SSO on) has no %s service", svc)
		}
	}
}
