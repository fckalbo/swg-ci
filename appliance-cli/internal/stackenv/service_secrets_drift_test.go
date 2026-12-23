package stackenv

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// Two writers produce secrets/<service>.env: prep_write_service_secrets (bash, every stack
// start) and WriteServiceSecrets (Go, every stack .env write). These tests fail when one is
// changed without the other.

const stackPrepareLib = "scripts/appliance/stack-prepare/lib-stack-prepare.sh"

// bashServiceSecretsWriter returns the embedded Python of prep_write_service_secrets.
func bashServiceSecretsWriter(t *testing.T) string {
	t.Helper()
	repo, err := FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(repo, stackPrepareLib))
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	start := strings.Index(text, "\nprep_write_service_secrets() {\n")
	if start < 0 {
		t.Fatalf("prep_write_service_secrets not found in %s", stackPrepareLib)
	}
	body := text[start:]
	open := strings.Index(body, "<<'PY'")
	end := strings.Index(body, "\nPY\n")
	if open < 0 || end < 0 || end < open {
		t.Fatalf("embedded Python of prep_write_service_secrets not found in %s", stackPrepareLib)
	}
	return body[open:end]
}

type bashServiceSecretWrite struct {
	Name     string
	Keys     []string
	UID      int // None in the script is root: the file keeps the owner of the writer (root on an appliance)
	Derived  []ServiceSecretDerived
	Defaults []ServiceSecretDefault
	Mongo    *MongoAccount // mongo_account=("user", "PASSWORD_KEY")
}

func parseBashServiceSecretWrites(t *testing.T, py string) []bashServiceSecretWrite {
	t.Helper()
	key := regexp.MustCompile(`"([^"]*)"`)
	// ("KEY", "SOURCE" | None, "fallback", ["WHEN", ...])
	derivedTuple := regexp.MustCompile(`\(\s*"([^"]+)"\s*,\s*(None|"[^"]*")\s*,\s*"([^"]*)"\s*,\s*\[([^\]]*)\]\s*\)`)
	// ("KEY", "value")
	defaultTuple := regexp.MustCompile(`\(\s*"([^"]+)"\s*,\s*"([^"]*)"\s*\)`)
	var out []bashServiceSecretWrite
	for _, block := range extractWriteCalls(t, py) {
		nameMatch := regexp.MustCompile(`(?s)^\s*"([^"]+)"\s*,\s*\[(.*?)\]`).FindStringSubmatch(block)
		if nameMatch == nil {
			t.Fatalf("%s: could not parse write() name/keys from %q", stackPrepareLib, truncate(block, 120))
		}
		w := bashServiceSecretWrite{Name: nameMatch[1]}
		for _, k := range key.FindAllStringSubmatch(nameMatch[2], -1) {
			w.Keys = append(w.Keys, k[1])
		}
		uidMatch := regexp.MustCompile(`uid=(None|\d+)`).FindStringSubmatch(block)
		if uidMatch == nil {
			t.Fatalf("%s: %s missing uid=", stackPrepareLib, w.Name)
		}
		if uidMatch[1] != "None" {
			uid, err := strconv.Atoi(uidMatch[1])
			if err != nil {
				t.Fatal(err)
			}
			w.UID = uid
		}
		if body, ok := bracketArg(block, "derived="); ok {
			for _, d := range derivedTuple.FindAllStringSubmatch(body, -1) {
				derived := ServiceSecretDerived{Key: d[1], From: strings.Trim(d[2], `"`), Fallback: d[3]}
				if d[2] == "None" {
					derived.From = ""
				}
				for _, k := range key.FindAllStringSubmatch(d[4], -1) {
					derived.When = append(derived.When, k[1])
				}
				w.Derived = append(w.Derived, derived)
			}
			if n := len(regexp.MustCompile(`\(`).FindAllString(body, -1)); n != len(w.Derived) {
				t.Fatalf("%s: %s has %d derived lines, %d understood by this test", stackPrepareLib, w.Name, n, len(w.Derived))
			}
		}
		if strings.Contains(block, "mongo_account=") {
			m := regexp.MustCompile(`mongo_account=\(\s*"([^"]+)"\s*,\s*"([^"]+)"\s*\)`).FindStringSubmatch(block)
			if m == nil {
				t.Fatalf("%s: %s has a mongo_account= this test does not understand", stackPrepareLib, w.Name)
			}
			w.Mongo = &MongoAccount{User: m[1], PasswordKey: m[2]}
		}
		if body, ok := bracketArg(block, "defaults="); ok {
			for _, d := range defaultTuple.FindAllStringSubmatch(body, -1) {
				w.Defaults = append(w.Defaults, ServiceSecretDefault{Key: d[1], Value: d[2]})
			}
			if n := len(regexp.MustCompile(`\(`).FindAllString(body, -1)); n != len(w.Defaults) {
				t.Fatalf("%s: %s has %d default lines, %d understood by this test", stackPrepareLib, w.Name, n, len(w.Defaults))
			}
		}
		out = append(out, w)
	}
	if n := len(regexp.MustCompile(`(?m)^write\(`).FindAllString(py, -1)); n != len(out) || n == 0 {
		t.Fatalf("%s: %d write(...) calls, %d understood by this test", stackPrepareLib, n, len(out))
	}
	return out
}

func extractWriteCalls(t *testing.T, py string) []string {
	t.Helper()
	var out []string
	for i := 0; i < len(py); {
		idx := strings.Index(py[i:], "\nwrite(")
		if idx < 0 {
			break
		}
		start := i + idx + 1 // at 'w'
		depth := 0
		j := start + len("write")
		for j < len(py) {
			switch py[j] {
			case '(':
				depth++
			case ')':
				depth--
				if depth == 0 {
					out = append(out, py[start+len("write("):j])
					i = j + 1
					j = len(py)
					continue
				}
			}
			j++
		}
		if depth != 0 {
			t.Fatalf("%s: unmatched write( starting at %d", stackPrepareLib, start)
		}
	}
	return out
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// bracketArg returns the body of name[...] with nested brackets balanced.
func bracketArg(block, name string) (string, bool) {
	idx := strings.Index(block, name+"[")
	if idx < 0 {
		return "", false
	}
	start := idx + len(name) + 1
	depth := 1
	for i := start; i < len(block); i++ {
		switch block[i] {
		case '[':
			depth++
		case ']':
			depth--
			if depth == 0 {
				return block[start:i], true
			}
		}
	}
	return "", false
}

func TestServiceSecretsTableMatchesStackPrepareBash(t *testing.T) {
	py := bashServiceSecretsWriter(t)
	var want []bashServiceSecretWrite
	for _, f := range ServiceSecretFiles {
		want = append(want, bashServiceSecretWrite{
			Name:     f.Name,
			Keys:     f.Keys,
			UID:      f.OwnerUID,
			Derived:  f.Derived,
			Defaults: f.DefaultWhenAbsent,
			Mongo:    f.MongoAccount,
		})
	}
	got := parseBashServiceSecretWrites(t, py)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("per-service secrets mapping differs (file names, keys, key order, owners, derived or defaults)\n%s: %+v\nGo ServiceSecretFiles: %+v",
			stackPrepareLib, got, want)
	}
	if len(got) != len(ServiceSecretFiles) {
		t.Fatalf("%d per-service files, want %d", len(got), len(ServiceSecretFiles))
	}
	// Pinned outside both writers: dropping a service from the Go table and the bash together
	// must still fail here (the DeepEqual above only proves the two agree).
	wantNames := []string{
		"cert-rotator.env", "sidecar.env", "mongodb.env", "keycloak.env", "keycloak-db.env",
		"dlp-engine.env", "dlp-worker.env", "saas-posture-worker.env", "mail-engine.env",
		"siem-exporter.env", // W9-1 (ruling SECRETS-PIN)
	}
	var gotNames []string
	for _, w := range got {
		gotNames = append(gotNames, w.Name)
	}
	if !reflect.DeepEqual(gotNames, wantNames) {
		t.Fatalf("per-service files %v, want %v", gotNames, wantNames)
	}

	// Modes. The temporary file is created 0600 and exclusively:
	// never `open(tmp, "w")`, which creates it with the umask's mode until a chmod follows.
	for _, frag := range []string{
		"os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)",
		"os.chmod(tmp, 0o600)",
		"os.makedirs(next_dir, mode=0o700)",
	} {
		if !strings.Contains(py, frag) {
			t.Errorf("%s no longer has %q: check serviceSecretsFileMode / serviceSecretsDirMode", stackPrepareLib, frag)
		}
	}
	if strings.Contains(py, "open(tmp, \"w\"") {
		t.Errorf("%s creates its temporary file with open(tmp, \"w\"): readable by others until the chmod", stackPrepareLib)
	}
	if serviceSecretsFileMode != 0o600 || serviceSecretsDirMode != 0o700 {
		t.Errorf("modes %o / %o, want 0600 / 0700", serviceSecretsFileMode, serviceSecretsDirMode)
	}

	// Default lines travel through write(..., defaults=[("KEY", "value"), ...]).
	var defaults []string
	for _, f := range ServiceSecretFiles {
		for _, d := range f.DefaultWhenAbsent {
			defaults = append(defaults, f.Name+" "+d.Key+"="+d.Value)
			frag := fmt.Sprintf("(\"%s\", \"%s\")", d.Key, d.Value)
			if !strings.Contains(py, frag) {
				t.Errorf("%s no longer has %q (default line %s=%s of %s)", stackPrepareLib, frag, d.Key, d.Value, f.Name)
			}
		}
	}
	if n := strings.Count(py, "defaults=["); n == 0 && len(defaults) > 0 {
		t.Errorf("%s has no defaults=[...] but the Go table has %d default lines (%v)", stackPrepareLib, len(defaults), defaults)
	}
}

// The real bash function and the Go writer, run on the same made-up stack .env, give the
// same bytes and modes.
func TestServiceSecretsSameBytesAsStackPrepareBash(t *testing.T) {
	for _, tool := range []string{"bash", "python3"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
	repo, err := FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	lib := filepath.Join(repo, stackPrepareLib)

	full := serviceSecretsFixtureVars()
	full["JWT_PRIVATE_KEY_PATH"] = "/fixture/jwt/private.pem"
	blank := serviceSecretsFixtureVars()
	blank["AI_DRILL_KEY"] = ""
	blank["JWT_PRIVATE_KEY_PATH"] = ""
	delete(blank, "MONGODB_ROOT_USER")
	// As Setup writes the stack .env (every value single-quoted, blank values kept as '').
	setupDotenv := func(vars SecretVars) string {
		path := filepath.Join(t.TempDir(), ".env")
		if err := WriteStagingDotenv(path, vars); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	// As a lab .env is written by hand: comments, no quotes, double quotes, a line without "=",
	// blanks around "=".
	const labDotenv = "# stack secrets (made-up values)\n\n" +
		"CERT_ROTATOR_API_TOKEN=fixture-unquoted-token\n" +
		"MONGODB_ROOT_PASSWORD=\"fixture-double-quoted\"\n" +
		"MONGODB_ROOT_USER = fixture_admin\n" +
		"not a variable line\n" +
		"AUDIT_CHAIN_SIGNING_KEY=fixture-audit-key==\n" +
		"JWT_PRIVATE_KEY_PATH=/fixture/lab/private.pem\n" +
		"REDIS_PASSWORD=fixture-redis\n"
	// Values compose would change if they were written bare: "$", " #", a blank, a double
	// quote, a backslash. Once as Setup writes them, once as a lab .env has them.
	awkward := SecretVars{
		"CERT_ROTATOR_API_TOKEN":  "fixture$dollar${X}$$",
		"AUDIT_CHAIN_SIGNING_KEY": "fixture #hash#",
		"AI_DRILL_KEY":            "fixture space  two",
		"JWT_PRIVATE_KEY_PATH":    `/fixture/"quoted"/private.pem`,
		"MONGODB_ROOT_PASSWORD":   `fixture\back\n\\slash $all #of "them"`,
		"MONGODB_ROOT_USER":       "fixture_admin",
	}
	const awkwardLabDotenv = "CERT_ROTATOR_API_TOKEN=fixture$dollar #hash\n" +
		"AUDIT_CHAIN_SIGNING_KEY=\"fixture \\\"inner\\\" $x\"\n" +
		"AI_DRILL_KEY=fixture\\back\n" +
		"MONGODB_ROOT_PASSWORD=\"fixture pa$$ #w \\y\"\n" +
		"MONGODB_ROOT_USER=fixture admin\n"
	// Keycloak / PostgreSQL (W2-L): the derived lines (aliases and fixed names).
	keycloak := SecretVars{
		"KEYCLOAK_ADMIN_USER":     "fixture-admin",
		"KEYCLOAK_ADMIN_PASSWORD": "fixture-admin-pw+/=",
		"KEYCLOAK_DB_USER":        "fixture-db-user",
		"KEYCLOAK_DB_PASSWORD":    "fixture-db-pw+/=",
	}
	const keycloakOwnNamesDotenv = "KEYCLOAK_ADMIN_PASSWORD=fixture-admin-pw\n" +
		"KEYCLOAK_DB_PASSWORD=fixture-db-pw\n" +
		"KC_DB_PASSWORD=fixture-own-kc-db-pw\n" +
		"KC_BOOTSTRAP_ADMIN_PASSWORD=\"fixture-own-bootstrap-pw\"\n" +
		"KEYCLOAK_ADMIN=fixture-own-admin\n" +
		"POSTGRES_PASSWORD=fixture-own-pg-pw\n" +
		"POSTGRES_USER=fixture-own-pg-user\n"
	cases := map[string]string{
		"generated":         setupDotenv(serviceSecretsFixtureVars()),
		"all keys set":      setupDotenv(full),
		"blank and absent":  setupDotenv(blank),
		"no mapped key set": setupDotenv(SecretVars{"REDIS_PASSWORD": "fixture-redis"}),
		"hand-written lab":  labDotenv,
		"awkward values":    setupDotenv(awkward),
		"awkward lab":       awkwardLabDotenv,

		"keycloak generated":       setupDotenv(keycloak),
		"keycloak own names":       keycloakOwnNamesDotenv,
		"keycloak db password":     "KEYCLOAK_DB_PASSWORD=fixture-db-pw\n",
		"keycloak admin password":  "KEYCLOAK_ADMIN_PASSWORD=fixture-admin-pw\nKEYCLOAK_DB_PASSWORD=''\nKEYCLOAK_DB_USER=\n",
		"keycloak awkward aliases": "KEYCLOAK_DB_PASSWORD='fixture $db #pw \"q\" \\b'\nKEYCLOAK_ADMIN_PASSWORD=\"fixture $admin pw\"\nKEYCLOAK_ADMIN_USER=fixture user\n",

		// W3-K r4: each worker's MONGODB_URI is built by both writers from its own account.
		"content accounts": setupDotenv(contentAccountsDriftVars()),
		"content accounts lab": "MONGODB_URI=mongodb://fixture_admin:x@mongo-rs-0:27017/\n" +
			"MONGODB_DLP_ENGINE_PASSWORD=\"fixture pa$$ #w \\y\"\nMONGODB_MAIL_ENGINE_PASSWORD=\n",
	}
	// The exact bytes, so that the two writers cannot agree on something else than the rule:
	// bare for [A-Za-z0-9_./:@%+=,-]*, single-quoted otherwise.
	dirID := "KEYCLOAK_DIRECTORY_CLIENT_ID=ai-swg-directory\n"
	pinned := map[string]map[string]string{
		"generated": {
			"cert-rotator.env": "CERT_ROTATOR_API_TOKEN=fixture-rotator-token\n",
			"sidecar.env": "AUDIT_CHAIN_SIGNING_KEY=fixture-audit-key==\nAI_DRILL_KEY=fixture-drill-key\n" +
				"MONGODB_ROOT_PASSWORD=fixture-mongo-pw/+=\nJWT_PRIVATE_KEY_PATH=/config/jwt/private.pem\n" + dirID,
			"mongodb.env": "MONGODB_ROOT_PASSWORD=fixture-mongo-pw/+=\nMONGODB_ROOT_USER=fixture_admin\n",
			// No Keycloak secret in this .env: directory client id default only.
			"keycloak.env":    dirID,
			"keycloak-db.env": "",
		},
		"hand-written lab": {
			"mongodb.env": "MONGODB_ROOT_PASSWORD=fixture-double-quoted\nMONGODB_ROOT_USER=fixture_admin\n",
		},
		"awkward values": {
			"cert-rotator.env": "CERT_ROTATOR_API_TOKEN='fixture$dollar${X}$$'\n",
			"sidecar.env": "AUDIT_CHAIN_SIGNING_KEY='fixture #hash#'\nAI_DRILL_KEY='fixture space  two'\n" +
				"JWT_PRIVATE_KEY_PATH='/fixture/\"quoted\"/private.pem'\n" +
				"MONGODB_ROOT_PASSWORD='fixture\\back\\n\\\\slash $all #of \"them\"'\n" + dirID,
			"mongodb.env": "MONGODB_ROOT_PASSWORD='fixture\\back\\n\\\\slash $all #of \"them\"'\nMONGODB_ROOT_USER=fixture_admin\n",
		},
		"awkward lab": {
			"cert-rotator.env": "CERT_ROTATOR_API_TOKEN='fixture$dollar #hash'\n",
			"mongodb.env":      "MONGODB_ROOT_PASSWORD='fixture pa$$ #w \\y'\nMONGODB_ROOT_USER='fixture admin'\n",
		},
		"keycloak generated": {
			"keycloak.env": "KEYCLOAK_ADMIN_USER=fixture-admin\nKEYCLOAK_ADMIN_PASSWORD=fixture-admin-pw+/=\n" +
				"KEYCLOAK_DB_PASSWORD=fixture-db-pw+/=\n" +
				"KC_DB_PASSWORD=fixture-db-pw+/=\nKC_BOOTSTRAP_ADMIN_PASSWORD=fixture-admin-pw+/=\n" +
				"KEYCLOAK_ADMIN=fixture-admin\nKC_BOOTSTRAP_ADMIN_USERNAME=fixture-admin\n" + dirID,
			"keycloak-db.env": "KEYCLOAK_DB_PASSWORD=fixture-db-pw+/=\nPOSTGRES_PASSWORD=fixture-db-pw+/=\n",
		},
		"keycloak own names": {
			"keycloak.env": "KEYCLOAK_ADMIN_PASSWORD=fixture-admin-pw\nKEYCLOAK_DB_PASSWORD=fixture-db-pw\n" +
				"KC_DB_PASSWORD=fixture-own-kc-db-pw\nKC_BOOTSTRAP_ADMIN_PASSWORD=fixture-own-bootstrap-pw\n" +
				"KEYCLOAK_ADMIN=fixture-own-admin\nKC_BOOTSTRAP_ADMIN_USERNAME=admin\n" + dirID,
			"keycloak-db.env": "POSTGRES_PASSWORD=fixture-own-pg-pw\nKEYCLOAK_DB_PASSWORD=fixture-db-pw\n",
		},
		"keycloak db password": {
			"keycloak.env":    "KEYCLOAK_DB_PASSWORD=fixture-db-pw\nKC_DB_PASSWORD=fixture-db-pw\n" + dirID,
			"keycloak-db.env": "KEYCLOAK_DB_PASSWORD=fixture-db-pw\nPOSTGRES_PASSWORD=fixture-db-pw\n",
		},
		"keycloak admin password": {
			"keycloak.env": "KEYCLOAK_ADMIN_PASSWORD=fixture-admin-pw\nKC_BOOTSTRAP_ADMIN_PASSWORD=fixture-admin-pw\n" +
				"KEYCLOAK_ADMIN=admin\nKC_BOOTSTRAP_ADMIN_USERNAME=admin\n" + dirID,
			"keycloak-db.env": "",
		},
		"keycloak awkward aliases": {
			"keycloak.env": "KEYCLOAK_ADMIN_USER='fixture user'\nKEYCLOAK_ADMIN_PASSWORD='fixture $admin pw'\n" +
				"KEYCLOAK_DB_PASSWORD='fixture $db #pw \"q\" \\b'\nKC_DB_PASSWORD='fixture $db #pw \"q\" \\b'\n" +
				"KC_BOOTSTRAP_ADMIN_PASSWORD='fixture $admin pw'\nKEYCLOAK_ADMIN='fixture user'\nKC_BOOTSTRAP_ADMIN_USERNAME='fixture user'\n" + dirID,
			"keycloak-db.env": "KEYCLOAK_DB_PASSWORD='fixture $db #pw \"q\" \\b'\nPOSTGRES_PASSWORD='fixture $db #pw \"q\" \\b'\n",
		},
	}
	pinned["content accounts"] = map[string]string{
		"dlp-engine.env": "DLP_ENGINE_INTERNAL_TOKEN=fixture-dlp-engine-internal-token-0123456789\n" +
			"MONGODB_URI='mongodb://swg_dlp_engine:fixture-dlp-engine%2B%2F%3D@mongo-rs-0:27017/?replicaSet=rs0&authSource=admin'\n",
		"dlp-worker.env":          "MONGODB_URI='mongodb://swg_dlp_worker:fixture+dlp+worker+%24x+%23y+%C3%A9@mongo-rs-0:27017/?replicaSet=rs0&authSource=admin'\n",
		"saas-posture-worker.env": "MONGODB_URI='mongodb://swg_saas_posture_worker:fixture-saas%22q%22%5Cb@mongo-rs-0:27017/?replicaSet=rs0&authSource=admin'\n",
		"mail-engine.env":         "MONGODB_URI='mongodb://swg_mail_engine:fixture-mail~engine.%2A@mongo-rs-0:27017/?replicaSet=rs0&authSource=admin'\n",
	}
	pinned["content accounts lab"] = map[string]string{
		"dlp-engine.env":  "MONGODB_URI='mongodb://swg_dlp_engine:fixture+pa%24%24+%23w+%5Cy@mongo-rs-0:27017/?replicaSet=rs0&authSource=admin'\n",
		"mail-engine.env": "",
	}
	for name, dotenv := range cases {
		t.Run(name, func(t *testing.T) {
			bashRoot, goRoot := t.TempDir(), t.TempDir()
			for _, root := range []string{bashRoot, goRoot} {
				if err := os.WriteFile(filepath.Join(root, ".env"), []byte(dotenv), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if out, err := runBashServiceSecretsWriter(bashRoot, lib); err != nil {
				t.Fatalf("prep_write_service_secrets: %v: %s", err, out)
			}
			for file, want := range pinned[name] {
				got, err := os.ReadFile(filepath.Join(ServiceSecretsDir(bashRoot), file))
				if err != nil {
					t.Fatal(err)
				}
				if string(got) != want {
					t.Errorf("%s (bash writer): %q, want %q", file, got, want)
				}
			}
			if err := WriteServiceSecretsFromDotenv(goRoot, filepath.Join(goRoot, ".env")); err != nil {
				t.Fatal(err)
			}
			for _, f := range ServiceSecretFiles {
				bashFile := filepath.Join(ServiceSecretsDir(bashRoot), f.Name)
				goFile := filepath.Join(ServiceSecretsDir(goRoot), f.Name)
				want, err := os.ReadFile(bashFile)
				if err != nil {
					t.Fatal(err)
				}
				got, err := os.ReadFile(goFile)
				if err != nil {
					t.Fatal(err)
				}
				if string(got) != string(want) {
					t.Errorf("%s: Go writer and bash writer differ (%d bytes against %d)", f.Name, len(got), len(want))
				}
				bs, _ := os.Stat(bashFile)
				gs, _ := os.Stat(goFile)
				if bs.Mode().Perm() != gs.Mode().Perm() || gs.Mode().Perm() != 0o600 {
					t.Errorf("%s: mode bash %o, Go %o, want 0600", f.Name, bs.Mode().Perm(), gs.Mode().Perm())
				}
			}
			bashNames, goNames := dirNames(t, ServiceSecretsDir(bashRoot)), dirNames(t, ServiceSecretsDir(goRoot))
			if !reflect.DeepEqual(bashNames, goNames) {
				t.Errorf("files written: bash %v, Go %v", bashNames, goNames)
			}
		})
	}
}

// runBashServiceSecretsWriter runs the real prep_write_service_secrets with ROOT=root.
func runBashServiceSecretsWriter(root, lib string) ([]byte, error) {
	script := `set -euo pipefail
ROOT=$1
log() { :; }
die() { echo "die: $*" >&2; exit 1; }
source "$2"
prep_write_service_secrets`
	cmd := exec.Command("bash", "-c", script, "bash", root, lib) //nolint:gosec // fixed script, test paths
	cmd.Dir = root
	return cmd.CombinedOutput()
}

// A value that cannot be single-quoted: both writers refuse, name the key and not the value,
// and leave the files that are there as they are.
func TestServiceSecretsBothWritersRefuseAnUnquotableValue(t *testing.T) {
	for _, tool := range []string{"bash", "python3"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
	repo, err := FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	lib := filepath.Join(repo, stackPrepareLib)
	good := "CERT_ROTATOR_API_TOKEN=fixture-rotator-token\nMONGODB_ROOT_PASSWORD=fixture-mongo-pw\nMONGODB_ROOT_USER=fixture_admin\n"
	// Double-quoted in the .env, so the single quote is part of the value for both parsers.
	bad := "CERT_ROTATOR_API_TOKEN=fixture-rotator-token-new\nMONGODB_ROOT_PASSWORD=\"fixture-it's-refused\"\nMONGODB_ROOT_USER=fixture_admin\n"

	bashRoot, goRoot := t.TempDir(), t.TempDir()
	write := func(root, dotenv string) {
		if err := os.WriteFile(filepath.Join(root, ".env"), []byte(dotenv), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(bashRoot, good)
	write(goRoot, good)
	if out, err := runBashServiceSecretsWriter(bashRoot, lib); err != nil {
		t.Fatalf("prep_write_service_secrets: %v: %s", err, out)
	}
	if err := WriteServiceSecretsFromDotenv(goRoot, filepath.Join(goRoot, ".env")); err != nil {
		t.Fatal(err)
	}
	before := map[string]string{}
	for _, f := range ServiceSecretFiles {
		b, err := os.ReadFile(filepath.Join(ServiceSecretsDir(goRoot), f.Name))
		if err != nil {
			t.Fatal(err)
		}
		before[f.Name] = string(b)
	}

	write(bashRoot, bad)
	write(goRoot, bad)
	out, bashErr := runBashServiceSecretsWriter(bashRoot, lib)
	goErr := WriteServiceSecretsFromDotenv(goRoot, filepath.Join(goRoot, ".env"))
	if bashErr == nil || goErr == nil {
		t.Fatalf("both writers must refuse: bash err %v, Go err %v", bashErr, goErr)
	}
	for who, msg := range map[string]string{"bash": string(out), "Go": goErr.Error()} {
		if !strings.Contains(msg, "MONGODB_ROOT_PASSWORD") {
			t.Errorf("%s writer: the message does not name the key: %q", who, msg)
		}
		if strings.Contains(msg, "fixture-it") || strings.Contains(msg, "s-refused") {
			t.Errorf("%s writer: the message carries the value: %q", who, msg)
		}
	}
	for _, root := range []string{bashRoot, goRoot} {
		for _, f := range ServiceSecretFiles {
			b, err := os.ReadFile(filepath.Join(ServiceSecretsDir(root), f.Name))
			if err != nil {
				t.Fatal(err)
			}
			if string(b) != before[f.Name] {
				t.Errorf("%s was replaced although the write was refused", f.Name)
			}
		}
		if names := dirNames(t, ServiceSecretsDir(root)); len(names) != len(ServiceSecretFiles) {
			t.Errorf("a temporary file was left behind: %v", names)
		}
	}
}

func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// contentAccountsDriftVars: a stack .env with the root sign-in, the root MONGODB_URI the
// sidecars use, and awkward account passwords (base64 signs, blanks, "$", "#", quotes, a
// backslash, non-ASCII, the characters URL escaping leaves alone).
func contentAccountsDriftVars() SecretVars {
	return SecretVars{
		"MONGODB_ROOT_USER":                    "fixture_admin",
		"MONGODB_ROOT_PASSWORD":                "fixture-mongo-pw/+=",
		"MONGODB_URI":                          MongoURI("fixture_admin", "fixture-mongo-pw/+="),
		"DLP_ENGINE_INTERNAL_TOKEN":            "fixture-dlp-engine-internal-token-0123456789",
		"MONGODB_DLP_ENGINE_PASSWORD":          "fixture-dlp-engine+/=",
		"MONGODB_DLP_WORKER_PASSWORD":          "fixture dlp worker $x #y \u00e9",
		"MONGODB_SAAS_POSTURE_WORKER_PASSWORD": `fixture-saas"q"\b`,
		"MONGODB_MAIL_ENGINE_PASSWORD":         "fixture-mail~engine.*",
	}
}
