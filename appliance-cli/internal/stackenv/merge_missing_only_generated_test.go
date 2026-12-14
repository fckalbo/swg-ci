package stackenv

import (
	"os"
	"path/filepath"
	"testing"
)

// P2: merge-missing adds GeneratedSecretKeys only — never ENVIRONMENT, plane IPs, or MONGODB_ROOT_USER.
func TestMergeMissingGeneratedLeavesNonGeneratedKeysUntouched(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	body := "REDIS_PASSWORD=keep\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	added, _, err := MergeMissingGeneratedSecrets(path, "10.0.0.1", "10.0.0.2")
	if err != nil {
		t.Fatal(err)
	}
	vars, err := ParseDotenv(path)
	if err != nil {
		t.Fatal(err)
	}
	if vars["REDIS_PASSWORD"] != "keep" {
		t.Fatal("REDIS_PASSWORD changed")
	}
	if _, ok := vars["ENVIRONMENT"]; ok {
		t.Fatal("ENVIRONMENT must not be added by merge-missing")
	}
	if _, ok := vars["MONGODB_ROOT_USER"]; ok {
		t.Fatal("MONGODB_ROOT_USER must not be added by merge-missing")
	}
	if _, ok := vars["SWG_MGMT_IP"]; ok {
		t.Fatal("SWG_MGMT_IP must not be added by merge-missing")
	}
	if _, ok := vars["SWG_DATA_IP"]; ok {
		t.Fatal("SWG_DATA_IP must not be added by merge-missing")
	}
	foundAudit := false
	for _, k := range added {
		if k == "AUDIT_CHAIN_SIGNING_KEY" {
			foundAudit = true
		}
		if k == "ENVIRONMENT" || k == "MONGODB_ROOT_USER" || k == "SWG_MGMT_IP" {
			t.Fatalf("non-generated key reported as added: %s", k)
		}
	}
	if !foundAudit {
		t.Fatal("expected AUDIT_CHAIN_SIGNING_KEY among added secrets")
	}
	if len(vars["AUDIT_CHAIN_SIGNING_KEY"]) < 32 {
		t.Fatal("missing AUDIT_CHAIN_SIGNING_KEY value")
	}
}
