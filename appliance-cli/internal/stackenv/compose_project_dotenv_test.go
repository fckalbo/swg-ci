package stackenv

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStageProjectDotenvForCompose(t *testing.T) {
	root := t.TempDir()
	staged := filepath.Join(t.TempDir(), "staged.env")
	if err := os.WriteFile(staged, []byte("REDIS_PASSWORD='x'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	unstage, project, err := stageProjectDotenvForCompose(root, staged)
	if err != nil {
		t.Fatal(err)
	}
	defer unstage()
	if project != filepath.Join(root, ".env") {
		t.Fatal(project)
	}
	b, err := os.ReadFile(project)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "REDIS_PASSWORD='x'\n" {
		t.Fatal(string(b))
	}
	unstage()
	if _, err := os.Stat(project); err == nil {
		t.Fatal("expected project .env removed after unstage")
	}
}

func TestBackupAndRestoreDotenv(t *testing.T) {
	root := t.TempDir()
	dest := ProjectDotenvPath(root)
	if err := os.WriteFile(dest, []byte("OLD=1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := BackupDotenvBeforeInstall(root); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dest, []byte("NEW=2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RestoreDotenvFromPrev(root); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(dest)
	if string(b) != "OLD=1\n" {
		t.Fatal(string(b))
	}
}
