package stackenv

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// W9-1e (CTO rulings W9-1 R2 and R3; design docs/design/w9-1-siem-tls.md §12.1, §13.13): the
// siem-exporter gets its own secrets file with REDIS_PASSWORD only, owner 10005, mode 0600, and
// its own least-privilege Mongo account. Written before the code: fails on 6c46734a.

const (
	siemExporterFile   = "siem-exporter.env"
	siemExporterUser   = "swg_siem_exporter"
	siemExporterPwdKey = "MONGODB_SIEM_EXPORTER_PASSWORD"
)

func siemExporterEntry(t *testing.T) ServiceSecretFile {
	t.Helper()
	for _, f := range ServiceSecretFiles {
		if f.Name == siemExporterFile {
			return f
		}
	}
	t.Fatalf("%s missing from ServiceSecretFiles", siemExporterFile)
	return ServiceSecretFile{}
}

func TestSiemExporterFileHasRedisOnlyAndItsOwnAccount(t *testing.T) {
	f := siemExporterEntry(t)
	if !slices.Equal(f.Keys, []string{"REDIS_PASSWORD"}) {
		t.Errorf("%s keys = %v, want [REDIS_PASSWORD]", siemExporterFile, f.Keys)
	}
	if len(f.Derived) != 0 {
		t.Errorf("%s derives %v, want nothing", siemExporterFile, f.Derived)
	}
	if f.OwnerUID != 10005 {
		t.Errorf("%s owner = %d, want 10005 (sidecar image USER)", siemExporterFile, f.OwnerUID)
	}
	if f.MongoAccount == nil || f.MongoAccount.User != siemExporterUser || f.MongoAccount.PasswordKey != siemExporterPwdKey {
		t.Errorf("%s Mongo account = %+v, want %s / %s", siemExporterFile, f.MongoAccount, siemExporterUser, siemExporterPwdKey)
	}
	if uid, chown := serviceSecretOwner(0, f); !chown || uid != 10005 {
		t.Errorf("as root the writer gives %s to %d (chown=%v), want 10005", siemExporterFile, uid, chown)
	}
}

func TestSiemExporterPasswordIsInMongodbEnvAndMintedBySetup(t *testing.T) {
	for _, f := range ServiceSecretFiles {
		if f.Name == "mongodb.env" && !slices.Contains(f.Keys, siemExporterPwdKey) {
			t.Errorf("mongodb.env lacks %s: mongo-rs-init cannot create the account", siemExporterPwdKey)
		}
	}
	if !slices.Contains(RequiredDotenvKeys, siemExporterPwdKey) {
		t.Errorf("RequiredDotenvKeys lacks %s", siemExporterPwdKey)
	}
	if !slices.Contains(GeneratedSecretKeys, siemExporterPwdKey) {
		t.Errorf("GeneratedSecretKeys lacks %s", siemExporterPwdKey)
	}
}

func TestSiemExporterFileIsWrittenOwnerOnlyWithItsAccount(t *testing.T) {
	root := t.TempDir()
	vars := contentMongoFixtureVars(t)
	vars[siemExporterPwdKey] = "fixture-siem-exporter+/="
	if err := WriteServiceSecrets(root, vars); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, ServiceSecretsDirName, siemExporterFile)
	st, err := os.Stat(path)
	if err != nil {
		t.Fatalf("%s not written: %v", siemExporterFile, err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("%s mode = %o, want 0600", siemExporterFile, st.Mode().Perm())
	}
	body := readServiceSecret(t, root, siemExporterFile)
	line, err := serviceSecretLine(siemExporterFile, "MONGODB_URI", MongoURI(siemExporterUser, vars[siemExporterPwdKey]))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, line) {
		t.Errorf("%s: no MONGODB_URI for %s", siemExporterFile, siemExporterUser)
	}
	noMongoRoot(t, siemExporterFile, body, vars)
	for _, k := range []string{"CERT_ROTATOR_API_TOKEN", "AUDIT_CHAIN_SIGNING_KEY", "AI_DRILL_KEY", "KEYCLOAK_ADMIN_PASSWORD"} {
		if strings.Contains(body, k) {
			t.Errorf("%s must not carry %s", siemExporterFile, k)
		}
	}
}
