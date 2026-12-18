package stackenv

import (
	"os"
	"path/filepath"
	"testing"
)

// proof36 (grok fx36 P2): the pack's SWG_*_MEM_LIMIT belong to the current Setup apply. A box that
// first got sidecar 1536m kept it through every later apply (MergeDotenv kept the on-disk value), and
// its workers were OOM-killed. A generated secret still keeps its first value.
func TestMergeDotenvReplacesMemLimitsButKeepsSecrets(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	onDisk := SecretVars{
		"SWG_SIDECAR_MEM_LIMIT": "1536m",
		"SWG_CLAMAV_MEM_LIMIT":  "1536m",
		"REDIS_PASSWORD":        "first",
		"SWG_OTHER_TUNING":      "keep",
	}
	generated := SecretVars{
		"SWG_SIDECAR_MEM_LIMIT": "2304m",
		"SWG_CLAMAV_MEM_LIMIT":  "2304m",
		"REDIS_PASSWORD":        "second",
		"SWG_OTHER_TUNING":      "new",
	}
	if err := MergeDotenv(path, onDisk, generated); err != nil {
		t.Fatal(err)
	}
	got, err := ParseDotenv(path)
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{
		"SWG_SIDECAR_MEM_LIMIT": "2304m", // the apply's SKU value replaces the first one
		"SWG_CLAMAV_MEM_LIMIT":  "2304m",
		"REDIS_PASSWORD":        "first", // data volumes were initialised with it
		"SWG_OTHER_TUNING":      "keep",  // only *_MEM_LIMIT joins the apply-owned keys
	} {
		if got[k] != want {
			t.Fatalf("%s = %q, want %q", k, got[k], want)
		}
	}
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("stack .env mode: %v %v", fi, err)
	}
}

func TestApplyOwnedMemLimitKeysOnly(t *testing.T) {
	for k, want := range map[string]bool{
		"SWG_SIDECAR_MEM_LIMIT":      true,
		"SWG_CLAMAV_MEM_LIMIT":       true,
		"SWG_KEYCLOAK_DB_MEM_LIMIT":  true,
		"SWG_MEM_LIMIT_NOTE":         false,
		"MEM_LIMIT":                  false,
		"SIDECAR_MEM_LIMIT":          false,
		"SWG_SIDECAR_MEM_LIMIT_HINT": false,
	} {
		if got := applyOwnedDotenvKey(k); got != want {
			t.Fatalf("applyOwnedDotenvKey(%q) = %v, want %v", k, got, want)
		}
	}
}
