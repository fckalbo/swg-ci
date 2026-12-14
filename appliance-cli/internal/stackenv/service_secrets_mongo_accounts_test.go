package stackenv

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// W3-K r4 (F-131 closed for real): each content worker signs in to Mongo with its own
// least-privilege account (created by scripts/runtime/mongo-rs-init-compose.sh), never with
// the root account and never with the stack .env's MONGODB_URI (built from root for the
// sidecars by EnsureComposeInterpolation).

// service secrets file -> account, .env key of its password
var contentMongoAccountsWant = map[string][2]string{
	"dlp-engine.env":          {"swg_dlp_engine", "MONGODB_DLP_ENGINE_PASSWORD"},
	"dlp-worker.env":          {"swg_dlp_worker", "MONGODB_DLP_WORKER_PASSWORD"},
	"saas-posture-worker.env": {"swg_saas_posture_worker", "MONGODB_SAAS_POSTURE_WORKER_PASSWORD"},
	"mail-engine.env":         {"swg_mail_engine", "MONGODB_MAIL_ENGINE_PASSWORD"},
}

func contentMongoFixtureVars(t *testing.T) SecretVars {
	t.Helper()
	vars := serviceSecretsFixtureVars()
	if err := EnsureComposeInterpolation(t.TempDir(), vars); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(vars["MONGODB_URI"], "fixture_admin") {
		t.Fatalf("fixture: the stack MONGODB_URI must be the root one")
	}
	vars["REDIS_PASSWORD"] = "fixture-redis"
	vars["DLP_ENGINE_INTERNAL_TOKEN"] = "fixture-dlp-engine-internal-token-0123456789"
	vars["MAIL_ENGINE_TOKEN"] = "fixture-mail-engine-token"
	vars["MONGODB_DLP_ENGINE_PASSWORD"] = "fixture-dlp-engine+/="
	vars["MONGODB_DLP_WORKER_PASSWORD"] = "fixture dlp worker $x #y"
	vars["MONGODB_SAAS_POSTURE_WORKER_PASSWORD"] = `fixture-saas"q"\b`
	vars["MONGODB_MAIL_ENGINE_PASSWORD"] = "fixture-mail~engine"
	return vars
}

func noMongoRoot(t *testing.T, name, body string, vars SecretVars) {
	t.Helper()
	for _, needle := range []string{
		"MONGODB_ROOT_USER", "MONGODB_ROOT_PASSWORD", vars["MONGODB_ROOT_USER"],
		vars["MONGODB_ROOT_PASSWORD"], "fixture-mongo-pw", vars["MONGODB_URI"],
	} {
		if needle != "" && strings.Contains(body, needle) {
			t.Errorf("%s carries Mongo root material (%q)", name, needle)
		}
	}
}

func TestContentWorkerFilesSignInWithTheirOwnMongoAccount(t *testing.T) {
	root := t.TempDir()
	vars := contentMongoFixtureVars(t)
	if err := WriteServiceSecrets(root, vars); err != nil {
		t.Fatal(err)
	}
	for name, acct := range contentMongoAccountsWant {
		body := readServiceSecret(t, root, name)
		line, err := serviceSecretLine(name, "MONGODB_URI", MongoURI(acct[0], vars[acct[1]]))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(body, line) {
			t.Errorf("%s: no MONGODB_URI for account %s built from %s", name, acct[0], acct[1])
		}
		if strings.Count(body, "MONGODB_URI=") != 1 {
			t.Errorf("%s: want exactly one MONGODB_URI line", name)
		}
		noMongoRoot(t, name, body, vars)
		for other, o := range contentMongoAccountsWant {
			if other != name && strings.Contains(body, o[0]) {
				t.Errorf("%s carries another worker's account %s", name, o[0])
			}
		}
	}
}

func TestContentWorkerFilesNeverFallBackToTheRootURI(t *testing.T) {
	root := t.TempDir()
	vars := contentMongoFixtureVars(t)
	for _, acct := range contentMongoAccountsWant {
		delete(vars, acct[1])
	}
	if err := WriteServiceSecrets(root, vars); err != nil {
		t.Fatal(err)
	}
	for name := range contentMongoAccountsWant {
		body := readServiceSecret(t, root, name)
		if strings.Contains(body, "MONGODB_URI") {
			t.Errorf("%s got a MONGODB_URI without its own account password", name)
		}
		noMongoRoot(t, name, body, vars)
	}
}

func TestMongodbEnvCarriesTheContentAccountPasswords(t *testing.T) {
	root := t.TempDir()
	vars := contentMongoFixtureVars(t)
	if err := WriteServiceSecrets(root, vars); err != nil {
		t.Fatal(err)
	}
	mongodb := readServiceSecret(t, root, "mongodb.env")
	for _, acct := range contentMongoAccountsWant {
		line, err := serviceSecretLine("mongodb.env", acct[1], vars[acct[1]])
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(mongodb, line) {
			t.Errorf("mongodb.env must carry %s (mongo-rs-init creates the account with it)", acct[1])
		}
	}
	for _, f := range ServiceSecretFiles {
		if f.Name == "mongodb.env" {
			continue
		}
		body := readServiceSecret(t, root, f.Name)
		for _, acct := range contentMongoAccountsWant {
			if strings.Contains(body, acct[1]+"=") {
				t.Errorf("%s must not carry %s", f.Name, acct[1])
			}
		}
	}
}

func TestGenerateSecretsMintsTheContentAccountPasswords(t *testing.T) {
	out, err := GenerateSecrets(SecretVars{}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{out["MONGODB_ROOT_PASSWORD"]: true}
	generated := strings.Join(GeneratedSecretKeys, ",")
	required := strings.Join(RequiredDotenvKeys, ",")
	for _, acct := range contentMongoAccountsWant {
		v := out[acct[1]]
		if len(v) != 44 {
			t.Errorf("%s: want 32 random bytes as base64 (44 chars), got %d chars", acct[1], len(v))
		}
		if seen[v] {
			t.Errorf("%s repeats another Mongo password", acct[1])
		}
		seen[v] = true
		if !strings.Contains(","+generated+",", ","+acct[1]+",") {
			t.Errorf("%s must be in GeneratedSecretKeys (stack-dotenv-merge-missing adds it on upgrade)", acct[1])
		}
		if !strings.Contains(","+required+",", ","+acct[1]+",") {
			t.Errorf("%s must be in RequiredDotenvKeys (no safe default)", acct[1])
		}
	}
	// Existing values are never replaced.
	keep, err := GenerateSecrets(SecretVars{"MONGODB_DLP_WORKER_PASSWORD": "fixture-keep"}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if keep["MONGODB_DLP_WORKER_PASSWORD"] != "fixture-keep" {
		t.Error("GenerateSecrets replaced an existing account password")
	}
}

// Upgrade from a box set up before r4: merge-missing adds the four passwords, keeps the rest.
func TestMergeMissingAddsTheContentAccountPasswords(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".env")
	body := "MONGODB_ROOT_USER=fixture_admin\nMONGODB_ROOT_PASSWORD=fixture-root\nMONGODB_MAIL_ENGINE_PASSWORD=fixture-keep\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	added, lines, err := MergeMissingGeneratedSecrets(path, "", "")
	if err != nil {
		t.Fatal(err)
	}
	vars, err := ParseDotenv(path)
	if err != nil {
		t.Fatal(err)
	}
	if vars["MONGODB_ROOT_PASSWORD"] != "fixture-root" || vars["MONGODB_MAIL_ENGINE_PASSWORD"] != "fixture-keep" {
		t.Fatal("merge-missing changed an existing value")
	}
	joined := strings.Join(added, ",")
	for _, k := range []string{"MONGODB_DLP_ENGINE_PASSWORD", "MONGODB_DLP_WORKER_PASSWORD", "MONGODB_SAAS_POSTURE_WORKER_PASSWORD"} {
		if len(vars[k]) != 44 || !strings.Contains(joined, k) {
			t.Errorf("merge-missing did not add %s", k)
		}
		for _, l := range lines {
			if vars[k] != "" && strings.Contains(l, vars[k]) {
				t.Errorf("a log line carries the value of %s", k)
			}
		}
	}
	if strings.Contains(joined, "MONGODB_MAIL_ENGINE_PASSWORD") {
		t.Error("merge-missing reported a key that was already set")
	}
}
