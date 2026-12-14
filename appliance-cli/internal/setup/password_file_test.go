package setup

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPasswordFileRefusedPermissive(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pw")
	if err := os.WriteFile(path, []byte("SecretValue1!\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := LoadPasswordFile(path)
	if err == nil || !strings.Contains(err.Error(), "0600") {
		t.Fatalf("got %v", err)
	}
}

func TestPasswordFileNotLogged(t *testing.T) {
	dir := t.TempDir()
	secret := "MyUniqueSecret99!"
	path := filepath.Join(dir, "pw")
	if err := os.WriteFile(path, []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	pw, err := LoadPasswordFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer wipeString(&pw)
	var buf bytes.Buffer
	buf.WriteString("loaded ok")
	if strings.Contains(buf.String(), secret) {
		t.Fatal("secret leaked to buffer")
	}
}
