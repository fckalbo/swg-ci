package answers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadExampleRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "answers.yaml")
	f := Example()
	if err := Save(path, f); err != nil {
		t.Fatal(err)
	}
	got, _, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Pack != "community-standard" || got.Accounts.AdminUser != "it.security" {
		t.Fatalf("%+v", got)
	}
}

func TestRejectSecretFields(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.yaml")
	body := "version: 1\nlang: en\npack: community-standard\naccounts:\n  admin_user: it.security\n  password: hunter2\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "secret field") {
		t.Fatalf("want secret rejection, got %v", err)
	}
}

func TestRejectUnknownFields(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "unk.yaml")
	body := "version: 1\nlang: en\npack: community-standard\nnot_a_field: 1\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := Load(path)
	if err == nil {
		t.Fatal("want unknown field rejection")
	}
	msg := strings.ToLower(err.Error())
	if !strings.Contains(msg, "field") && !strings.Contains(msg, "not_a_field") && !strings.Contains(msg, "unknown") {
		t.Fatalf("want unknown field rejection, got %v", err)
	}
}

func TestSaveOmitsPasswords(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "answers.yaml")
	if err := Save(path, Example()); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.ToLower(string(raw))
	for _, bad := range []string{"password", "secret", "token", "private"} {
		if strings.Contains(s, bad) {
			t.Fatalf("saved answers contain %q:\n%s", bad, raw)
		}
	}
}
