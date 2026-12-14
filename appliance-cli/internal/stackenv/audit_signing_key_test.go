package stackenv

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// W2-K2 / F-032 upgrade path: Setup (and GenerateSecrets) must mint AUDIT_CHAIN_SIGNING_KEY.
func TestAuditChainSigningKeyIsGeneratedAndRequired(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = w, w
	out, genErr := GenerateSecrets(SecretVars{}, "10.0.0.1", "10.0.0.2")
	os.Stdout, os.Stderr = oldOut, oldErr
	w.Close()
	printed, _ := io.ReadAll(r)
	if genErr != nil {
		t.Fatal(genErr)
	}
	key := out["AUDIT_CHAIN_SIGNING_KEY"]
	if len(key) < 32 {
		t.Fatalf("AUDIT_CHAIN_SIGNING_KEY must be at least 32 characters (got %d)", len(key))
	}
	if len(printed) != 0 {
		t.Fatalf("GenerateSecrets wrote %d bytes to stdout/stderr", len(printed))
	}
	if !strings.Contains(strings.Join(RequiredDotenvKeys, ","), "AUDIT_CHAIN_SIGNING_KEY") {
		t.Fatal("RequiredDotenvKeys must list AUDIT_CHAIN_SIGNING_KEY")
	}
	other, err := GenerateSecrets(SecretVars{}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if other["AUDIT_CHAIN_SIGNING_KEY"] == key {
		t.Fatal("AUDIT_CHAIN_SIGNING_KEY must be random per call")
	}
	again, err := GenerateSecrets(out, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if again["AUDIT_CHAIN_SIGNING_KEY"] != key {
		t.Fatal("existing AUDIT_CHAIN_SIGNING_KEY overwritten")
	}
	keep := strings.Repeat("a", 48)
	kept, err := GenerateSecrets(SecretVars{"AUDIT_CHAIN_SIGNING_KEY": keep}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if kept["AUDIT_CHAIN_SIGNING_KEY"] != keep {
		t.Fatal("existing AUDIT_CHAIN_SIGNING_KEY overwritten when caller passes another value")
	}
}

// MergeMissingGeneratedSecrets adds a missing AUDIT_CHAIN_SIGNING_KEY once and never changes an existing one.
func TestMergeMissingGeneratedAddsAuditSigningKeyOnce(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	if err := os.WriteFile(path, []byte("REDIS_PASSWORD=keep-me\nENVIRONMENT=production\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chown(path, os.Getuid(), os.Getgid()); err != nil {
		t.Fatal(err)
	}

	added, logLines, err := MergeMissingGeneratedSecrets(path, "10.0.0.1", "10.0.0.2")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, k := range added {
		if k == "AUDIT_CHAIN_SIGNING_KEY" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected AUDIT_CHAIN_SIGNING_KEY in added keys, got %v", added)
	}
	vars, err := ParseDotenv(path)
	if err != nil {
		t.Fatal(err)
	}
	first := vars["AUDIT_CHAIN_SIGNING_KEY"]
	if len(first) < 32 {
		t.Fatal("merged AUDIT_CHAIN_SIGNING_KEY too short")
	}
	if vars["REDIS_PASSWORD"] != "keep-me" {
		t.Fatal("existing REDIS_PASSWORD changed")
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf(".env mode %o, want 0600", st.Mode().Perm())
	}
	named := false
	for _, line := range logLines {
		if strings.Contains(line, first) {
			t.Fatalf("log line leaked signing key value: %q", line)
		}
		if strings.Contains(line, "AUDIT_CHAIN_SIGNING_KEY") {
			named = true
		}
	}
	if !named {
		t.Fatalf("expected a log line naming AUDIT_CHAIN_SIGNING_KEY, got %v", logLines)
	}

	// Second call: nothing added; value unchanged even when GenerateSecrets would mint another.
	added2, _, err := MergeMissingGeneratedSecrets(path, "10.0.0.1", "10.0.0.2")
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range added2 {
		if k == "AUDIT_CHAIN_SIGNING_KEY" {
			t.Fatal("second merge re-added AUDIT_CHAIN_SIGNING_KEY")
		}
	}
	vars2, _ := ParseDotenv(path)
	if vars2["AUDIT_CHAIN_SIGNING_KEY"] != first {
		t.Fatal("existing AUDIT_CHAIN_SIGNING_KEY changed on second merge")
	}
}

func TestMergeMissingGeneratedNeverChangesExistingSigningKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".env")
	keep := strings.Repeat("b", 40)
	body := "AUDIT_CHAIN_SIGNING_KEY=" + keep + "\nREDIS_PASSWORD=x\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	added, _, err := MergeMissingGeneratedSecrets(path, "", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range added {
		if k == "AUDIT_CHAIN_SIGNING_KEY" {
			t.Fatal("must not report existing key as added")
		}
	}
	vars, _ := ParseDotenv(path)
	if vars["AUDIT_CHAIN_SIGNING_KEY"] != keep {
		t.Fatal("existing AUDIT_CHAIN_SIGNING_KEY was changed")
	}
}
