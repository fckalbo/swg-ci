package stackenv

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateSecretsAddsAiGuard(t *testing.T) {
	out, err := GenerateSecrets(SecretVars{}, "10.0.0.1", "10.0.0.2")
	if err != nil {
		t.Fatal(err)
	}
	if len(out["AI_GUARD_INTERNAL_TOKEN"]) < 32 {
		t.Fatal("token too short")
	}
	if len(out["AI_GUARD_REDIS_PASSWORD"]) != 32 || strings.ContainsAny(out["AI_GUARD_REDIS_PASSWORD"], "+/=@:") {
		t.Fatal("redis password must be 32 URL-safe chars")
	}
	again, _ := GenerateSecrets(out, "", "")
	if again["AI_GUARD_INTERNAL_TOKEN"] != out["AI_GUARD_INTERNAL_TOKEN"] {
		t.Fatal("existing secret overwritten")
	}
}

func TestSecretsIncludeAIDrillKey(t *testing.T) {
	out, err := GenerateSecrets(SecretVars{}, "10.0.0.1", "10.0.0.2")
	if err != nil {
		t.Fatal(err)
	}
	key := out["AI_DRILL_KEY"]
	if len(key) != 64 || strings.Trim(key, "0123456789abcdef") != "" {
		t.Fatalf("AI_DRILL_KEY must be 64 lowercase hex characters (got %d characters)", len(key))
	}
	other, err := GenerateSecrets(SecretVars{}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if other["AI_DRILL_KEY"] == key {
		t.Fatal("AI_DRILL_KEY must be random per call")
	}
	again, err := GenerateSecrets(out, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if again["AI_DRILL_KEY"] != key {
		t.Fatal("existing AI_DRILL_KEY overwritten")
	}
	// A value already in .env is kept as it is (same rule as AI_GUARD_INTERNAL_TOKEN).
	kept, err := GenerateSecrets(SecretVars{"AI_DRILL_KEY": strings.Repeat("0f", 32)}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if kept["AI_DRILL_KEY"] != strings.Repeat("0f", 32) {
		t.Fatal("existing AI_DRILL_KEY overwritten")
	}
}

// F-003: cert-rotator refuses every change without CERT_ROTATOR_API_TOKEN (fail closed).
func TestSecretsIncludeCertRotatorToken(t *testing.T) {
	// GenerateSecrets must never print a secret: capture stdout and stderr around it.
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
	tok := out["CERT_ROTATOR_API_TOKEN"]
	if len(tok) < 32 {
		t.Fatalf("CERT_ROTATOR_API_TOKEN must be at least 32 characters (got %d)", len(tok))
	}
	if strings.HasPrefix(tok, "__") {
		t.Fatal("CERT_ROTATOR_API_TOKEN must not look like the .env.example placeholder")
	}
	if len(printed) != 0 {
		t.Fatalf("GenerateSecrets wrote %d bytes to stdout/stderr", len(printed))
	}
	other, err := GenerateSecrets(SecretVars{}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if other["CERT_ROTATOR_API_TOKEN"] == tok {
		t.Fatal("CERT_ROTATOR_API_TOKEN must be random per call")
	}
	again, err := GenerateSecrets(out, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if again["CERT_ROTATOR_API_TOKEN"] != tok {
		t.Fatal("existing CERT_ROTATOR_API_TOKEN overwritten")
	}
	keep := strings.Repeat("k", 48)
	kept, err := GenerateSecrets(SecretVars{"CERT_ROTATOR_API_TOKEN": keep}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if kept["CERT_ROTATOR_API_TOKEN"] != keep {
		t.Fatal("existing CERT_ROTATOR_API_TOKEN overwritten")
	}
	// The staging .env carries it at mode 0600.
	path := filepath.Join(t.TempDir(), "staging.env")
	if err := WriteStagingDotenv(path, out); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("staging .env mode %o, want 600", st.Mode().Perm())
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), "CERT_ROTATOR_API_TOKEN=") {
		t.Fatal("staging .env lacks CERT_ROTATOR_API_TOKEN")
	}
}

// W2-L / F-062: Keycloak production mode needs a Postgres password minted like other secrets.
func TestSecretsIncludeKeycloakDBPassword(t *testing.T) {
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
	if len(printed) != 0 {
		t.Fatalf("GenerateSecrets wrote %d bytes to stdout/stderr", len(printed))
	}
	pw := out["KEYCLOAK_DB_PASSWORD"]
	if len(pw) < 32 {
		t.Fatalf("KEYCLOAK_DB_PASSWORD must be at least 32 characters (got %d)", len(pw))
	}
	// The database user is not a setting: compose fixes it (POSTGRES_USER / KC_DB_USERNAME).
	if _, ok := out["KEYCLOAK_DB_USER"]; ok {
		t.Fatal("GenerateSecrets sets KEYCLOAK_DB_USER, a key nothing reads")
	}
	other, err := GenerateSecrets(SecretVars{}, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if other["KEYCLOAK_DB_PASSWORD"] == pw {
		t.Fatal("KEYCLOAK_DB_PASSWORD must be random per call")
	}
	again, err := GenerateSecrets(out, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if again["KEYCLOAK_DB_PASSWORD"] != pw {
		t.Fatal("existing KEYCLOAK_DB_PASSWORD overwritten")
	}
	generated := false
	for _, k := range GeneratedSecretKeys {
		if k == "KEYCLOAK_DB_PASSWORD" {
			generated = true
		}
	}
	if !generated {
		t.Fatal("KEYCLOAK_DB_PASSWORD must be in GeneratedSecretKeys for stack-dotenv-merge-missing")
	}
	required := false
	for _, k := range RequiredDotenvKeys {
		if k == "KEYCLOAK_DB_PASSWORD" {
			required = true
		}
	}
	if !required {
		t.Fatal("KEYCLOAK_DB_PASSWORD belongs in RequiredDotenvKeys (no safe default)")
	}
}
