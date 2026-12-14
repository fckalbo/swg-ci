package setup

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/answers"
)

func saveAnswersWithPasswordFiles(t *testing.T, dir string, ex answers.File, adminPW, consolePW string) string {
	t.Helper()
	adminF := filepath.Join(dir, "admin.pw")
	consoleF := filepath.Join(dir, "console.pw")
	if err := os.WriteFile(adminF, []byte(adminPW), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(consoleF, []byte(consolePW), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "answers.yaml")
	if err := answers.Save(path, ex); err != nil {
		t.Fatal(err)
	}
	append := "\nadmin_password_file: " + adminF + "\nconsole_password_file: " + consoleF + "\n"
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(append); err != nil {
		_ = f.Close()
		t.Fatal(err)
	}
	_ = f.Close()
	return path
}
