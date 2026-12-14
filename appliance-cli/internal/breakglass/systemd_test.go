package breakglass

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestSystemdUnitsVerify(t *testing.T) {
	repoRoot := filepath.Join("..", "..", "..")
	files := []string{
		filepath.Join(repoRoot, "config/systemd/amastan-breakglass-expire.service"),
		filepath.Join(repoRoot, "config/systemd/amastan-breakglass-expire.timer"),
		filepath.Join(repoRoot, "config/systemd/amastan-breakglass-boot.service"),
	}
	for _, f := range files {
		if _, err := os.Stat(f); err != nil {
			t.Fatalf("missing %s: %v", f, err)
		}
	}
	if _, err := exec.LookPath("systemd-analyze"); err != nil {
		t.Skip("systemd-analyze not available")
	}
	tmp := t.TempDir()
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		text = stringsReplaceExecStart(text, "/bin/true")
		adj := filepath.Join(tmp, filepath.Base(f))
		if err := os.WriteFile(adj, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("systemd-analyze", "verify", adj)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("verify %s: %v\n%s", f, err, out)
		}
	}
}

func stringsReplaceExecStart(unit, execStart string) string {
	lines := strings.Split(unit, "\n")
	for i, ln := range lines {
		if strings.HasPrefix(strings.TrimSpace(ln), "ExecStart=") {
			lines[i] = "ExecStart=" + execStart
		}
	}
	return strings.Join(lines, "\n")
}
