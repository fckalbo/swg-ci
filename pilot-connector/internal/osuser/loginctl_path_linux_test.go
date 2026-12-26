//go:build linux

package osuser

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// W7-LINUX L1 (review2 P4, parity rows 7 and 19): the root service asks logind through loginctl.
// exec.Command("loginctl") looks the name up in the service's own PATH, whatever cmd.Env says, so a
// loginctl planted earlier in that PATH would decide who is signed in. The tool is run by its
// absolute path, as the trust area does (ca/host_linux.go loginctlTool).

func fakeTool(t *testing.T, dir, marker string) string {
	t.Helper()
	p := filepath.Join(dir, "loginctl")
	script := "#!/bin/sh\necho ran > '" + marker + "'\necho ActiveSession=\n"
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLinuxLoginctlIsRunByItsAbsolutePathNeverFromPATH(t *testing.T) {
	work := t.TempDir()
	ownDir, plantedDir := filepath.Join(work, "own"), filepath.Join(work, "planted")
	for _, d := range []string{ownDir, plantedDir} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	ownMark, plantedMark := filepath.Join(work, "own.ran"), filepath.Join(work, "planted.ran")
	own := fakeTool(t, ownDir, ownMark)
	fakeTool(t, plantedDir, plantedMark)

	old := loginctlPath
	t.Cleanup(func() { loginctlPath = old })
	loginctlPath = own
	t.Setenv("PATH", plantedDir)

	out, err := defaultRunLoginctl(context.Background(), "show-seat", "seat0")
	if err != nil {
		t.Fatalf("loginctl by its path: %v", err)
	}
	if !strings.Contains(string(out), "ActiveSession=") {
		t.Fatalf("unexpected output %q", out)
	}
	if _, err := os.Stat(plantedMark); err == nil {
		t.Fatal("the loginctl found on PATH was run")
	}
	if _, err := os.Stat(ownMark); err != nil {
		t.Fatal("the loginctl at its absolute path was not run")
	}
}

func TestLinuxLoginctlPathIsTheSystemOne(t *testing.T) {
	if loginctlPath != "/usr/bin/loginctl" {
		t.Fatalf("loginctl path %q, want /usr/bin/loginctl (absolute, root-owned folder)", loginctlPath)
	}
}
