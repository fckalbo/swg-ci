package stackenv

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
)

// Made-up values only. None of them is a real secret.
func serviceSecretsFixtureVars() SecretVars {
	return SecretVars{
		"CERT_ROTATOR_API_TOKEN":  "fixture-rotator-token",
		"AUDIT_CHAIN_SIGNING_KEY": "fixture-audit-key==",
		"AI_DRILL_KEY":            "fixture-drill-key",
		"MONGODB_ROOT_PASSWORD":   "fixture-mongo-pw/+=",
		"MONGODB_ROOT_USER":       "fixture_admin",
		// Unmapped control-plane noise: must never appear in any secrets file.
		"ADMIN_PASSWORD_HASH": "$2a$12$fixturefixturefixturefi",
	}
}

func readServiceSecret(t *testing.T, root, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(ServiceSecretsDir(root), name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestWriteServiceSecretsFilesKeysAndModes(t *testing.T) {
	root := t.TempDir()
	if err := WriteServiceSecrets(root, serviceSecretsFixtureVars()); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"cert-rotator.env": "CERT_ROTATOR_API_TOKEN=fixture-rotator-token\n",
		"sidecar.env": "AUDIT_CHAIN_SIGNING_KEY=fixture-audit-key==\n" +
			"AI_DRILL_KEY=fixture-drill-key\n" +
			"MONGODB_ROOT_PASSWORD=fixture-mongo-pw/+=\n" +
			"JWT_PRIVATE_KEY_PATH=/config/jwt/private.pem\n" +
			"KEYCLOAK_DIRECTORY_CLIENT_ID=ai-swg-directory\n",
		"mongodb.env": "MONGODB_ROOT_PASSWORD=fixture-mongo-pw/+=\n" +
			"MONGODB_ROOT_USER=fixture_admin\n",
		// No Keycloak secret in this .env: directory client id default only; db file empty.
		"keycloak.env":            "KEYCLOAK_DIRECTORY_CLIENT_ID=ai-swg-directory\n",
		"keycloak-db.env":         "",
		"dlp-engine.env":          "",
		"dlp-worker.env":          "",
		"saas-posture-worker.env": "",
		"mail-engine.env":         "",
		"siem-exporter.env":       "", // W9-1 (ruling SECRETS-PIN)
	}
	for name, body := range want {
		if got := readServiceSecret(t, root, name); got != body {
			t.Errorf("%s: content differs from the mapping (%d bytes, want %d)", name, len(got), len(body))
		}
		st, err := os.Lstat(filepath.Join(ServiceSecretsDir(root), name))
		if err != nil {
			t.Fatal(err)
		}
		if !st.Mode().IsRegular() || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v, want a regular file 0600", name, st.Mode())
		}
	}
	dir, err := os.Lstat(ServiceSecretsDir(root))
	if err != nil {
		t.Fatal(err)
	}
	if !dir.IsDir() || dir.Mode().Perm() != 0o700 {
		t.Errorf("secrets directory mode %v, want 0700", dir.Mode())
	}
	entries, err := os.ReadDir(ServiceSecretsDir(root))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != len(want) {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("secrets directory holds %v, want only the %d service files (no temporary file left)", names, len(want))
	}
}

func TestWriteServiceSecretsSkipsBlankValuesAndUnmappedKeys(t *testing.T) {
	root := t.TempDir()
	vars := serviceSecretsFixtureVars()
	vars["AI_DRILL_KEY"] = "   "
	delete(vars, "MONGODB_ROOT_USER")
	if err := WriteServiceSecrets(root, vars); err != nil {
		t.Fatal(err)
	}
	if got := readServiceSecret(t, root, "sidecar.env"); strings.Contains(got, "AI_DRILL_KEY") {
		t.Error("a blank value must not get a line")
	}
	if got := readServiceSecret(t, root, "mongodb.env"); got != "MONGODB_ROOT_PASSWORD=fixture-mongo-pw/+=\n" {
		t.Error("an absent key must not get a line")
	}
	for _, f := range ServiceSecretFiles {
		got := readServiceSecret(t, root, f.Name)
		if strings.Contains(got, "ADMIN_PASSWORD_HASH") {
			t.Errorf("%s holds a key that is not in its mapping", f.Name)
		}
	}
	// Nothing at all in the stack .env: the files still exist (compose needs them).
	empty := t.TempDir()
	if err := WriteServiceSecrets(empty, SecretVars{}); err != nil {
		t.Fatal(err)
	}
	if got := readServiceSecret(t, empty, "cert-rotator.env"); got != "" {
		t.Error("cert-rotator.env must be empty when the token is absent")
	}
	if got := readServiceSecret(t, empty, "mongodb.env"); got != "" {
		t.Error("mongodb.env must be empty when its keys are absent")
	}
}

// The default line is written only when the key is not in the stack .env at all (bash:
// `if "JWT_PRIVATE_KEY_PATH" not in vals`).
func TestWriteServiceSecretsJWTKeyPathDefault(t *testing.T) {
	const def = "JWT_PRIVATE_KEY_PATH=/config/jwt/private.pem\n"
	cases := []struct {
		name string
		set  func(SecretVars)
		want string
		not  string
	}{
		{"absent", func(v SecretVars) {}, def, ""},
		{"set", func(v SecretVars) { v["JWT_PRIVATE_KEY_PATH"] = "/fixture/jwt.pem" }, "JWT_PRIVATE_KEY_PATH=/fixture/jwt.pem\n", def},
		{"blank", func(v SecretVars) { v["JWT_PRIVATE_KEY_PATH"] = "" }, "", "JWT_PRIVATE_KEY_PATH"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			vars := serviceSecretsFixtureVars()
			c.set(vars)
			if err := WriteServiceSecrets(root, vars); err != nil {
				t.Fatal(err)
			}
			got := readServiceSecret(t, root, "sidecar.env")
			if c.want != "" && !strings.Contains(got, c.want) {
				t.Errorf("sidecar.env lacks %q", strings.TrimSpace(c.want))
			}
			if c.not != "" && strings.Contains(got, c.not) {
				t.Errorf("sidecar.env must not hold %q", strings.TrimSpace(c.not))
			}
			if n := strings.Count(got, "JWT_PRIVATE_KEY_PATH="); n > 1 {
				t.Errorf("JWT_PRIVATE_KEY_PATH written %d times", n)
			}
			for _, other := range []string{"cert-rotator.env", "mongodb.env"} {
				if strings.Contains(readServiceSecret(t, root, other), "JWT_PRIVATE_KEY_PATH") {
					t.Errorf("%s must not hold JWT_PRIVATE_KEY_PATH", other)
				}
			}
		})
	}
}

func TestWriteServiceSecretsReplacesFilesAndTightensMode(t *testing.T) {
	root := t.TempDir()
	dir := ServiceSecretsDir(root)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	// An empty CI stub and a file left world-readable are both replaced.
	if err := os.WriteFile(filepath.Join(dir, "sidecar.env"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cert-rotator.env"), []byte("CERT_ROTATOR_API_TOKEN=fixture-old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "README.md"), []byte("kept\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	vars := serviceSecretsFixtureVars()
	for i := 0; i < 2; i++ { // a second run gives the same result
		if err := WriteServiceSecrets(root, vars); err != nil {
			t.Fatal(err)
		}
	}
	if got := readServiceSecret(t, root, "cert-rotator.env"); got != "CERT_ROTATOR_API_TOKEN=fixture-rotator-token\n" {
		t.Error("cert-rotator.env was not replaced by the current value")
	}
	for _, f := range ServiceSecretFiles {
		st, err := os.Stat(filepath.Join(dir, f.Name))
		if err != nil {
			t.Fatal(err)
		}
		if st.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %o, want 0600", f.Name, st.Mode().Perm())
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "README.md")); string(b) != "kept\n" {
		t.Error("the writer touched a file that is not in its mapping")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != len(ServiceSecretFiles)+1 {
		t.Errorf("%d entries in secrets/, want the service files and README.md only", len(entries))
	}
}

// A symbolic link planted at a destination is replaced by the new file; what it points at
// is neither written nor removed.
func TestWriteServiceSecretsDoesNotFollowSymlinkAtDestination(t *testing.T) {
	root := t.TempDir()
	dir := ServiceSecretsDir(root)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("untouched\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, f := range ServiceSecretFiles {
		if err := os.Symlink(victim, filepath.Join(dir, f.Name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := WriteServiceSecrets(root, serviceSecretsFixtureVars()); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(victim); err != nil || string(b) != "untouched\n" {
		t.Fatalf("the link target was written or removed (err %v)", err)
	}
	for _, f := range ServiceSecretFiles {
		st, err := os.Lstat(filepath.Join(dir, f.Name))
		if err != nil {
			t.Fatal(err)
		}
		if !st.Mode().IsRegular() {
			t.Errorf("%s is still not a regular file: %v", f.Name, st.Mode())
		}
	}
}

func TestWriteServiceSecretsRefusesSymlinkedDirectory(t *testing.T) {
	root := t.TempDir()
	elsewhere := t.TempDir()
	if err := os.Symlink(elsewhere, ServiceSecretsDir(root)); err != nil {
		t.Fatal(err)
	}
	err := WriteServiceSecrets(root, serviceSecretsFixtureVars())
	if err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("want a refusal for a linked secrets directory, got %v", err)
	}
	if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
		t.Fatal("files were written through the link")
	}
}

// A value that cannot be single-quoted is refused: the error names the key, never the value,
// and no file is written or replaced.
func TestWriteServiceSecretsRefusesValuesItCannotQuote(t *testing.T) {
	cases := map[string]string{
		"line break":      "fixture-line1\nINJECTED=1",
		"carriage return": "fixture-line1\rINJECTED=1",
		"single quote":    "fixture-it's-INJECTED",
		"NUL":             "fixture-line1\x00INJECTED",
	}
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			vars := serviceSecretsFixtureVars()
			vars["MONGODB_ROOT_PASSWORD"] = bad
			err := WriteServiceSecrets(root, vars)
			if err == nil {
				t.Fatal("the value must be refused")
			}
			if strings.Contains(err.Error(), "fixture-") || strings.Contains(err.Error(), "INJECTED") {
				t.Fatalf("the error carries the value: %v", err)
			}
			if !strings.Contains(err.Error(), "MONGODB_ROOT_PASSWORD") {
				t.Fatalf("the error must name the key: %v", err)
			}
			// Nothing is written when one file cannot be rendered.
			if _, statErr := os.Stat(ServiceSecretsDir(root)); statErr == nil {
				t.Fatal("secrets directory was created although the write was refused")
			}

			// Existing files stay as they were (cert-rotator.env comes first in the table and
			// could be rendered: it must not be replaced on its own).
			kept := t.TempDir()
			if err := WriteServiceSecrets(kept, serviceSecretsFixtureVars()); err != nil {
				t.Fatal(err)
			}
			vars["CERT_ROTATOR_API_TOKEN"] = "fixture-rotator-token-new"
			if err := WriteServiceSecrets(kept, vars); err == nil {
				t.Fatal("the value must be refused")
			}
			if got := readServiceSecret(t, kept, "cert-rotator.env"); got != "CERT_ROTATOR_API_TOKEN=fixture-rotator-token\n" {
				t.Fatal("a file was replaced although the write was refused")
			}
		})
	}
}

// Compose applies its env-file rules when it reads these files: a bare "$" is interpolated,
// " #" starts a comment. Bare only for characters compose never interprets, single-quoted
// (literal for compose) otherwise.
func TestServiceSecretLineQuoting(t *testing.T) {
	cases := []struct {
		value string
		want  string
	}{
		{"abcXYZ019", "K=abcXYZ019\n"},
		{"A_b./:@%+=,-z", "K=A_b./:@%+=,-z\n"},
		{"dGVzdA+/==", "K=dGVzdA+/==\n"}, // base64, standard alphabet
		{"dGVzdA-_", "K=dGVzdA-_\n"},     // base64, URL alphabet
		{"/config/jwt/private.pem", "K=/config/jwt/private.pem\n"},
		{"fixture$dollar", "K='fixture$dollar'\n"},
		{"fixture ${X}", "K='fixture ${X}'\n"},
		{"fixture #hash", "K='fixture #hash'\n"},
		{"fixture#hash", "K='fixture#hash'\n"},
		{"fixture space", "K='fixture space'\n"},
		{" fixture-leading", "K=' fixture-leading'\n"},
		{`fixture"double`, "K='fixture\"double'\n"},
		{`fixture\back\n`, "K='fixture\\back\\n'\n"},
		{"fixture\ttab", "K='fixture\ttab'\n"},
		{"fixture!&*()[]{}<>|;~`?^", "K='fixture!&*()[]{}<>|;~`?^'\n"},
		{"fixture-é", "K='fixture-é'\n"},
	}
	for _, c := range cases {
		got, err := serviceSecretLine("sidecar.env", "K", c.value)
		if err != nil {
			t.Errorf("%q: %v", c.value, err)
			continue
		}
		if got != c.want {
			t.Errorf("value %q: line %q, want %q", c.value, got, c.want)
		}
	}
}

// No change for an existing appliance: everything Setup generates is made of characters that
// stay bare, so the files it gets are byte for byte what they were (KEY=value, no quotes).
func TestServiceSecretsOfGeneratedValuesStayUnquoted(t *testing.T) {
	for i := 0; i < 20; i++ {
		gen, err := GenerateSecrets(SecretVars{}, "192.0.2.10", "192.0.2.11")
		if err != nil {
			t.Fatal(err)
		}
		root := t.TempDir()
		if err := WriteServiceSecrets(root, gen); err != nil {
			t.Fatal(err)
		}
		want := map[string]string{
			"cert-rotator.env": "CERT_ROTATOR_API_TOKEN=" + gen["CERT_ROTATOR_API_TOKEN"] + "\n",
			"sidecar.env": "AUDIT_CHAIN_SIGNING_KEY=" + gen["AUDIT_CHAIN_SIGNING_KEY"] + "\n" +
				"AI_DRILL_KEY=" + gen["AI_DRILL_KEY"] + "\n" +
				"MONGODB_ROOT_PASSWORD=" + gen["MONGODB_ROOT_PASSWORD"] + "\n" +
				"KEYCLOAK_DIRECTORY_CLIENT_ID=" + gen["KEYCLOAK_DIRECTORY_CLIENT_ID"] + "\n" +
				"KEYCLOAK_DIRECTORY_CLIENT_SECRET=" + gen["KEYCLOAK_DIRECTORY_CLIENT_SECRET"] + "\n" +
				"JWT_PRIVATE_KEY_PATH=/config/jwt/private.pem\n",
			"mongodb.env": "MONGODB_ROOT_PASSWORD=" + gen["MONGODB_ROOT_PASSWORD"] + "\n" +
				"MONGODB_ROOT_USER=" + gen["MONGODB_ROOT_USER"] + "\n" +
				// W3-K r4: the content workers' account passwords, for mongo-rs-init.
				"MONGODB_DLP_ENGINE_PASSWORD=" + gen["MONGODB_DLP_ENGINE_PASSWORD"] + "\n" +
				"MONGODB_DLP_WORKER_PASSWORD=" + gen["MONGODB_DLP_WORKER_PASSWORD"] + "\n" +
				"MONGODB_SAAS_POSTURE_WORKER_PASSWORD=" + gen["MONGODB_SAAS_POSTURE_WORKER_PASSWORD"] + "\n" +
				"MONGODB_MAIL_ENGINE_PASSWORD=" + gen["MONGODB_MAIL_ENGINE_PASSWORD"] + "\n" +
				// W9-1 (ruling SECRETS-PIN): the SIEM exporter's account password.
				"MONGODB_SIEM_EXPORTER_PASSWORD=" + gen["MONGODB_SIEM_EXPORTER_PASSWORD"] + "\n",
			// The copied keys, then the names the images read (aliases and the fixed admin name).
			"keycloak.env": "KEYCLOAK_ADMIN_USER=" + gen["KEYCLOAK_ADMIN_USER"] + "\n" +
				"KEYCLOAK_ADMIN_PASSWORD=" + gen["KEYCLOAK_ADMIN_PASSWORD"] + "\n" +
				"KEYCLOAK_DB_PASSWORD=" + gen["KEYCLOAK_DB_PASSWORD"] + "\n" +
				"KEYCLOAK_DIRECTORY_CLIENT_ID=" + gen["KEYCLOAK_DIRECTORY_CLIENT_ID"] + "\n" +
				"KEYCLOAK_DIRECTORY_CLIENT_SECRET=" + gen["KEYCLOAK_DIRECTORY_CLIENT_SECRET"] + "\n" +
				"KC_DB_PASSWORD=" + gen["KEYCLOAK_DB_PASSWORD"] + "\n" +
				"KC_BOOTSTRAP_ADMIN_PASSWORD=" + gen["KEYCLOAK_ADMIN_PASSWORD"] + "\n" +
				"KEYCLOAK_ADMIN=" + gen["KEYCLOAK_ADMIN_USER"] + "\n" +
				"KC_BOOTSTRAP_ADMIN_USERNAME=" + gen["KEYCLOAK_ADMIN_USER"] + "\n",
			"keycloak-db.env": "KEYCLOAK_DB_PASSWORD=" + gen["KEYCLOAK_DB_PASSWORD"] + "\n" +
				"POSTGRES_PASSWORD=" + gen["KEYCLOAK_DB_PASSWORD"] + "\n",
			// W3-K r4: then MONGODB_URI for the worker's own account. A built value, not a
			// generated one: its "?" and "&" make the writer single-quote it (pinned here).
			"dlp-engine.env": "REDIS_PASSWORD=" + gen["REDIS_PASSWORD"] + "\n" +
				"DLP_ENGINE_INTERNAL_TOKEN=" + gen["DLP_ENGINE_INTERNAL_TOKEN"] + "\n" +
				"MONGODB_URI='" + MongoURI("swg_dlp_engine", gen["MONGODB_DLP_ENGINE_PASSWORD"]) + "'\n",
			"dlp-worker.env": "REDIS_PASSWORD=" + gen["REDIS_PASSWORD"] + "\n" +
				"MONGODB_URI='" + MongoURI("swg_dlp_worker", gen["MONGODB_DLP_WORKER_PASSWORD"]) + "'\n",
			"saas-posture-worker.env": "REDIS_PASSWORD=" + gen["REDIS_PASSWORD"] + "\n" +
				"MONGODB_URI='" + MongoURI("swg_saas_posture_worker", gen["MONGODB_SAAS_POSTURE_WORKER_PASSWORD"]) + "'\n",
			"mail-engine.env": "MAIL_ENGINE_TOKEN=" + gen["MAIL_ENGINE_TOKEN"] + "\n" +
				"MONGODB_URI='" + MongoURI("swg_mail_engine", gen["MONGODB_MAIL_ENGINE_PASSWORD"]) + "'\n",
			// W9-1 (ruling SECRETS-PIN)
			"siem-exporter.env": "REDIS_PASSWORD=" + gen["REDIS_PASSWORD"] + "\n" +
				"MONGODB_URI='" + MongoURI("swg_siem_exporter", gen["MONGODB_SIEM_EXPORTER_PASSWORD"]) + "'\n",
		}
		// The database user is not a setting (compose fixes it): nothing generates one.
		if _, ok := gen["KEYCLOAK_DB_USER"]; ok {
			t.Fatal("GenerateSecrets sets KEYCLOAK_DB_USER, a key nothing reads")
		}
		if len(want) != len(ServiceSecretFiles) {
			t.Fatalf("%d service files, this test knows %d", len(ServiceSecretFiles), len(want))
		}
		for _, f := range ServiceSecretFiles {
			got := readServiceSecret(t, root, f.Name)
			if got != want[f.Name] {
				t.Fatalf("%s: a generated value is not written as plain KEY=value", f.Name)
			}
			// Every generated value stays bare; the account MONGODB_URI line (exact text above)
			// is the one quoted line.
			if strings.ContainsAny(regexp.MustCompile(`(?m)^MONGODB_URI='[^'\n]*'\n`).ReplaceAllString(got, ""), "'\"") {
				t.Fatalf("%s: a generated value was quoted", f.Name)
			}
		}
		for _, k := range []string{
			"CERT_ROTATOR_API_TOKEN", "AUDIT_CHAIN_SIGNING_KEY", "AI_DRILL_KEY", "MONGODB_ROOT_PASSWORD", "MONGODB_ROOT_USER",
			"KEYCLOAK_ADMIN_USER", "KEYCLOAK_ADMIN_PASSWORD", "KEYCLOAK_DB_PASSWORD",
			"KEYCLOAK_DIRECTORY_CLIENT_ID", "KEYCLOAK_DIRECTORY_CLIENT_SECRET",
			"REDIS_PASSWORD", "DLP_ENGINE_INTERNAL_TOKEN", "MAIL_ENGINE_TOKEN",
		} {
			if gen[k] == "" {
				t.Fatalf("GenerateSecrets no longer sets %s", k)
			}
		}
	}
}

// Derived lines (W2-L): the Keycloak and PostgreSQL images read the database password and
// the bootstrap admin under their own names. Those names are aliases of the .env keys, or a
// fixed value; a name the .env sets itself is copied and wins.
func TestServiceSecretsDerivedLines(t *testing.T) {
	read := func(t *testing.T, vars SecretVars) (kc, db string) {
		t.Helper()
		root := t.TempDir()
		if err := WriteServiceSecrets(root, vars); err != nil {
			t.Fatal(err)
		}
		return readServiceSecret(t, root, "keycloak.env"), readServiceSecret(t, root, "keycloak-db.env")
	}
	t.Run("aliases of the .env keys", func(t *testing.T) {
		kc, db := read(t, SecretVars{
			"KEYCLOAK_ADMIN_USER":     "fixture-admin",
			"KEYCLOAK_ADMIN_PASSWORD": "fixture-admin-pw",
			"KEYCLOAK_DB_USER":        "fixture-db-user",
			"KEYCLOAK_DB_PASSWORD":    "fixture-db-pw",
		})
		// The bootstrap admin name is KEYCLOAK_ADMIN_USER; KEYCLOAK_DB_USER is not a setting
		// (compose fixes the database user), so it is in neither file.
		if kc != "KEYCLOAK_ADMIN_USER=fixture-admin\nKEYCLOAK_ADMIN_PASSWORD=fixture-admin-pw\n"+
			"KEYCLOAK_DB_PASSWORD=fixture-db-pw\n"+
			"KC_DB_PASSWORD=fixture-db-pw\nKC_BOOTSTRAP_ADMIN_PASSWORD=fixture-admin-pw\n"+
			"KEYCLOAK_ADMIN=fixture-admin\nKC_BOOTSTRAP_ADMIN_USERNAME=fixture-admin\n"+
			"KEYCLOAK_DIRECTORY_CLIENT_ID=ai-swg-directory\n" {
			t.Errorf("keycloak.env: %q", kc)
		}
		if db != "KEYCLOAK_DB_PASSWORD=fixture-db-pw\nPOSTGRES_PASSWORD=fixture-db-pw\n" {
			t.Errorf("keycloak-db.env: %q", db)
		}
	})
	t.Run("a name the .env sets itself wins", func(t *testing.T) {
		kc, db := read(t, SecretVars{
			"KEYCLOAK_ADMIN_PASSWORD":     "fixture-admin-pw",
			"KEYCLOAK_DB_PASSWORD":        "fixture-db-pw",
			"KC_DB_PASSWORD":              "fixture-own-kc-db-pw",
			"KC_BOOTSTRAP_ADMIN_PASSWORD": "fixture-own-bootstrap-pw",
			"KEYCLOAK_ADMIN":              "fixture-own-admin",
			"POSTGRES_PASSWORD":           "fixture-own-pg-pw",
			"POSTGRES_USER":               "fixture-own-pg-user",
		})
		if kc != "KEYCLOAK_ADMIN_PASSWORD=fixture-admin-pw\nKEYCLOAK_DB_PASSWORD=fixture-db-pw\n"+
			"KC_DB_PASSWORD=fixture-own-kc-db-pw\nKC_BOOTSTRAP_ADMIN_PASSWORD=fixture-own-bootstrap-pw\n"+
			"KEYCLOAK_ADMIN=fixture-own-admin\nKC_BOOTSTRAP_ADMIN_USERNAME=admin\n"+
			"KEYCLOAK_DIRECTORY_CLIENT_ID=ai-swg-directory\n" {
			t.Errorf("keycloak.env: %q", kc)
		}
		if db != "POSTGRES_PASSWORD=fixture-own-pg-pw\nKEYCLOAK_DB_PASSWORD=fixture-db-pw\n" {
			t.Errorf("keycloak-db.env: %q", db)
		}
	})
	t.Run("only the database password", func(t *testing.T) {
		kc, db := read(t, SecretVars{"KEYCLOAK_DB_PASSWORD": "fixture-db-pw"})
		if kc != "KEYCLOAK_DB_PASSWORD=fixture-db-pw\nKC_DB_PASSWORD=fixture-db-pw\n"+
			"KEYCLOAK_DIRECTORY_CLIENT_ID=ai-swg-directory\n" {
			t.Errorf("keycloak.env: %q", kc)
		}
		if db != "KEYCLOAK_DB_PASSWORD=fixture-db-pw\nPOSTGRES_PASSWORD=fixture-db-pw\n" {
			t.Errorf("keycloak-db.env: %q", db)
		}
	})
	t.Run("only the admin password", func(t *testing.T) {
		kc, db := read(t, SecretVars{"KEYCLOAK_ADMIN_PASSWORD": "fixture-admin-pw", "KEYCLOAK_DB_PASSWORD": "  "})
		if kc != "KEYCLOAK_ADMIN_PASSWORD=fixture-admin-pw\nKC_BOOTSTRAP_ADMIN_PASSWORD=fixture-admin-pw\n"+
			"KEYCLOAK_ADMIN=admin\nKC_BOOTSTRAP_ADMIN_USERNAME=admin\n"+
			"KEYCLOAK_DIRECTORY_CLIENT_ID=ai-swg-directory\n" {
			t.Errorf("keycloak.env: %q", kc)
		}
		if db != "" {
			t.Errorf("keycloak-db.env: %q", db)
		}
	})
	t.Run("an alias follows the quoting rule and the refusal", func(t *testing.T) {
		kc, db := read(t, SecretVars{"KEYCLOAK_DB_PASSWORD": "fixture $db #pw"})
		if kc != "KEYCLOAK_DB_PASSWORD='fixture $db #pw'\nKC_DB_PASSWORD='fixture $db #pw'\n"+
			"KEYCLOAK_DIRECTORY_CLIENT_ID=ai-swg-directory\n" {
			t.Errorf("keycloak.env: %q", kc)
		}
		if db != "KEYCLOAK_DB_PASSWORD='fixture $db #pw'\nPOSTGRES_PASSWORD='fixture $db #pw'\n" {
			t.Errorf("keycloak-db.env: %q", db)
		}
		err := WriteServiceSecrets(t.TempDir(), SecretVars{"KEYCLOAK_DB_PASSWORD": "fixture-it's"})
		if err == nil || !strings.Contains(err.Error(), "KEYCLOAK_DB_PASSWORD") || strings.Contains(err.Error(), "fixture-it") {
			t.Errorf("want a refusal naming the key only, got %v", err)
		}
	})
	t.Run("no Keycloak key at all", func(t *testing.T) {
		kc, db := read(t, SecretVars{"REDIS_PASSWORD": "fixture-redis"})
		if kc != "KEYCLOAK_DIRECTORY_CLIENT_ID=ai-swg-directory\n" || db != "" {
			t.Errorf("keycloak.env %q, keycloak-db.env %q: want directory id default only", kc, db)
		}
	})
}

// The rotator token is in cert-rotator.env only: sidecar.env is read by every sidecar,
// sidecar-c and sidecar-d included, and they must not get it.
func TestRotatorTokenIsOnlyInCertRotatorEnv(t *testing.T) {
	for _, f := range ServiceSecretFiles {
		has := false
		for _, k := range f.Keys {
			if k == "CERT_ROTATOR_API_TOKEN" {
				has = true
			}
		}
		for _, d := range f.DefaultWhenAbsent {
			if d.Key == "CERT_ROTATOR_API_TOKEN" {
				has = true
			}
		}
		for _, d := range f.Derived {
			if d.Key == "CERT_ROTATOR_API_TOKEN" || d.From == "CERT_ROTATOR_API_TOKEN" {
				has = true
			}
		}
		if has != (f.Name == "cert-rotator.env") {
			t.Errorf("%s: carries CERT_ROTATOR_API_TOKEN = %v", f.Name, has)
		}
	}
	root := t.TempDir()
	if err := WriteServiceSecrets(root, serviceSecretsFixtureVars()); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"sidecar.env", "mongodb.env", "keycloak.env", "keycloak-db.env"} {
		got := readServiceSecret(t, root, name)
		if strings.Contains(got, "CERT_ROTATOR_API_TOKEN") || strings.Contains(got, "fixture-rotator-token") {
			t.Errorf("%s holds the rotator token", name)
		}
	}
}

func TestWriteServiceSecretsPrintsNothing(t *testing.T) {
	root := t.TempDir()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = w, w
	runErr := WriteServiceSecrets(root, serviceSecretsFixtureVars())
	os.Stdout, os.Stderr = oldOut, oldErr
	w.Close()
	printed, _ := io.ReadAll(r)
	if runErr != nil {
		t.Fatal(runErr)
	}
	if len(printed) != 0 {
		t.Fatalf("the writer printed %d bytes", len(printed))
	}
}

func TestServiceSecretOwnerOnlyAsRoot(t *testing.T) {
	want := map[string]int{
		"cert-rotator.env": 10004, "sidecar.env": 10005, "mongodb.env": 0,
		"keycloak.env": 1000, "keycloak-db.env": 0,
		"dlp-engine.env": 10005, "dlp-worker.env": 10005,
		"saas-posture-worker.env": 10005, "mail-engine.env": 10005,
		"siem-exporter.env": 10005, // W9-1 (ruling SECRETS-PIN)
	}
	if len(ServiceSecretFiles) != len(want) {
		t.Fatalf("%d service files, want %d", len(ServiceSecretFiles), len(want))
	}
	for _, f := range ServiceSecretFiles {
		uid, chown := serviceSecretOwner(0, f)
		if !chown || uid != want[f.Name] {
			t.Errorf("%s as root: owner %d chown %v, want %d true", f.Name, uid, chown, want[f.Name])
		}
		if _, chown := serviceSecretOwner(1000, f); chown {
			t.Errorf("%s as a normal user: the owner must be left alone", f.Name)
		}
	}
}

func TestWriteServiceSecretsOwnerOnDisk(t *testing.T) {
	root := t.TempDir()
	if err := WriteServiceSecrets(root, serviceSecretsFixtureVars()); err != nil {
		t.Fatal(err)
	}
	for _, f := range ServiceSecretFiles {
		st, err := os.Stat(filepath.Join(ServiceSecretsDir(root), f.Name))
		if err != nil {
			t.Fatal(err)
		}
		sys, ok := st.Sys().(*syscall.Stat_t)
		if !ok {
			t.Skip("no uid on this platform")
		}
		want := os.Geteuid()
		if want == 0 {
			want = f.OwnerUID
		}
		if int(sys.Uid) != want {
			t.Errorf("%s: owner uid %d, want %d (euid %d)", f.Name, sys.Uid, want, os.Geteuid())
		}
	}
}

func TestWriteServiceSecretsFromDotenvNeedsAStackDotenv(t *testing.T) {
	root := t.TempDir()
	if err := WriteServiceSecrets(root, serviceSecretsFixtureVars()); err != nil {
		t.Fatal(err)
	}
	before := readServiceSecret(t, root, "sidecar.env")

	missing := filepath.Join(root, ".env")
	if err := WriteServiceSecretsFromDotenv(root, missing); err == nil {
		t.Fatal("a missing stack .env must be an error")
	}
	if err := os.WriteFile(missing, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteServiceSecretsFromDotenv(root, missing); err == nil {
		t.Fatal("an empty stack .env must be an error")
	}
	if readServiceSecret(t, root, "sidecar.env") != before {
		t.Fatal("the existing files were replaced although there was no stack .env to write them from")
	}
}

func TestWriteServiceSecretsFromDotenvReadsQuotedValues(t *testing.T) {
	root := t.TempDir()
	envFile := filepath.Join(root, ".env")
	if err := MergeDotenv(envFile, SecretVars{}, serviceSecretsFixtureVars()); err != nil {
		t.Fatal(err)
	}
	if err := WriteServiceSecretsFromDotenv(root, envFile); err != nil {
		t.Fatal(err)
	}
	if got := readServiceSecret(t, root, "mongodb.env"); got != "MONGODB_ROOT_PASSWORD=fixture-mongo-pw/+=\nMONGODB_ROOT_USER=fixture_admin\n" {
		t.Error("mongodb.env does not hold the unquoted .env values")
	}
}

// InstallDotenv is what stack-dotenv-install runs: the per-service files are there, and
// current, as soon as the stack .env is.
func TestInstallDotenvWritesServiceSecrets(t *testing.T) {
	root := testRoots(t)
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	vars := serviceSecretsFixtureVars()
	if err := InstallDotenv(vars); err != nil {
		t.Fatal(err)
	}
	if got := readServiceSecret(t, root, "cert-rotator.env"); got != "CERT_ROTATOR_API_TOKEN=fixture-rotator-token\n" {
		t.Fatal("stack-dotenv-install did not write secrets/cert-rotator.env from the installed .env")
	}
	for _, f := range ServiceSecretFiles {
		if _, err := os.Stat(filepath.Join(ServiceSecretsDir(root), f.Name)); err != nil {
			t.Fatalf("%s missing after the dotenv install: %v", f.Name, err)
		}
	}
	// A later apply keeps generated secrets (MergeDotenv), and the files follow the .env on disk,
	// not the values the caller passed.
	vars["CERT_ROTATOR_API_TOKEN"] = "fixture-rotator-token-second-apply"
	vars["MONGODB_ROOT_USER"] = ""
	if err := InstallDotenv(vars); err != nil {
		t.Fatal(err)
	}
	onDisk, err := ParseDotenv(DotEnvPath())
	if err != nil {
		t.Fatal(err)
	}
	if got := readServiceSecret(t, root, "cert-rotator.env"); got != "CERT_ROTATOR_API_TOKEN="+onDisk["CERT_ROTATOR_API_TOKEN"]+"\n" {
		t.Fatal("secrets/cert-rotator.env does not match the installed .env")
	}
	if onDisk["CERT_ROTATOR_API_TOKEN"] != "fixture-rotator-token" {
		t.Fatal("a generated secret was replaced by a second install")
	}
}

func TestInstallDotenvFailsWhenServiceSecretsCannotBeWritten(t *testing.T) {
	root := testRoots(t)
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	// secrets is a file: the directory cannot be used.
	if err := os.WriteFile(ServiceSecretsDir(root), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := InstallDotenv(serviceSecretsFixtureVars())
	if err == nil || !strings.Contains(err.Error(), "service secrets") {
		t.Fatalf("the dotenv install must fail when the service files cannot be written, got %v", err)
	}
	if strings.Contains(err.Error(), "fixture-") {
		t.Fatalf("the error carries a value: %v", err)
	}
}

func TestLinkInstallRootForTestHasItsOwnSecretsDirectory(t *testing.T) {
	repo, err := FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	root := LinkInstallRootForTest(t, repo)
	st, err := os.Lstat(ServiceSecretsDir(root))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.IsDir() {
		t.Fatalf("test install root secrets is %v, want a real directory", st.Mode())
	}
	if entries, _ := os.ReadDir(ServiceSecretsDir(root)); len(entries) != 0 {
		t.Fatalf("test install root secrets is not empty: %d entries", len(entries))
	}
	for _, name := range []string{".env", ".env.prev"} {
		if _, err := os.Lstat(filepath.Join(root, name)); err == nil {
			t.Fatalf("test install root has %s", name)
		}
	}
	real, err := filepath.EvalSymlinks(ServiceSecretsDir(root))
	if err != nil {
		t.Fatal(err)
	}
	repoReal, err := filepath.EvalSymlinks(repo)
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(real+string(os.PathSeparator), repoReal+string(os.PathSeparator)) {
		t.Fatalf("test install root secrets resolves into the checkout: %s", real)
	}

	// Writing the service files for the test root leaves the checkout's secrets/ as it was.
	before := snapshotDirForTest(t, filepath.Join(repo, ServiceSecretsDirName))
	if err := WriteServiceSecrets(root, serviceSecretsFixtureVars()); err != nil {
		t.Fatal(err)
	}
	if after := snapshotDirForTest(t, filepath.Join(repo, ServiceSecretsDirName)); after != before {
		t.Fatalf("the checkout's secrets/ changed:\nbefore:\n%s\nafter:\n%s", before, after)
	}
}

// snapshotDirForTest lists names, sizes, modes and mtimes (never content).
func snapshotDirForTest(t *testing.T, dir string) string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return "(no directory)"
	}
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(&b, "%s %s %d %d\n", e.Name(), info.Mode(), info.Size(), info.ModTime().UnixNano())
	}
	return b.String()
}
