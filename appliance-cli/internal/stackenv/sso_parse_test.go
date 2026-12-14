package stackenv

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseSSOEnabledTable(t *testing.T) {
	cases := []struct {
		raw     string
		on      bool
		unknown bool
	}{
		{"", false, false},
		{"0", false, false},
		{"1", true, false},
		{" 1 ", true, false},
		{"true", false, true},
		{"yes", false, true},
		{"on", false, true},
		{"TRUE", false, true},
		{"2", false, true},
		{"1 #x", false, true},
	}
	for _, tc := range cases {
		on, unknown := ParseSSOEnabled(tc.raw)
		if on != tc.on || unknown != tc.unknown {
			t.Fatalf("%q: got on=%v unknown=%v want on=%v unknown=%v",
				tc.raw, on, unknown, tc.on, tc.unknown)
		}
	}
}

// TestParseSSOEnabledHarness is driven by the cross-language pytest table via env.
func TestParseSSOEnabledHarness(t *testing.T) {
	raw, ok := os.LookupEnv("W2L_SSO_RAW")
	if !ok {
		t.Skip("W2L_SSO_RAW not set")
	}
	want := os.Getenv("W2L_SSO_WANT") == "1"
	on, _ := ParseSSOEnabled(raw)
	if on != want {
		t.Fatalf("ParseSSOEnabled(%q)=%v want %v", raw, on, want)
	}
}

func TestEnsureUpgradeDefaultsLeavesEmptySSOLine(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	if err := os.WriteFile(path, []byte("SWG_SSO_ENABLED=\nREDIS_PASSWORD=x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	added, _, err := EnsureUpgradeDefaults(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range added {
		if k == "SWG_SSO_ENABLED" {
			t.Fatal("must not mint SWG_SSO_ENABLED over an empty present line")
		}
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "SWG_SSO_ENABLED=") {
		t.Fatalf("empty SWG_SSO_ENABLED line was removed: %s", body)
	}
	if strings.Contains(string(body), "SWG_SSO_ENABLED=1") || strings.Contains(string(body), "SWG_SSO_ENABLED='1'") {
		t.Fatalf("empty SWG_SSO_ENABLED was minted to 1: %s", body)
	}
}
