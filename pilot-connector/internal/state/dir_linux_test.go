//go:build linux

package state

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// W7-LINUX L1 parity row 2: on Windows the state is machine-wide (ProgramData\AI-SWG\pilot, set
// by the installer). On Linux it fell back to ~/.config/ai-swg-pilot of whoever ran the agent
// (gap probe P01). It must be /var/lib/amastan-agent (0700 root), and nothing is taken from a
// home folder.

const linuxStateHelperEnv = "AMASTAN_W7_STATE_HELPER"

// TestLinuxStateDirHelper is not a test on its own: the tests below run it in a child process
// with a clean environment and read what it prints.
func TestLinuxStateDirHelper(t *testing.T) {
	if os.Getenv(linuxStateHelperEnv) != "1" {
		t.Skip("helper for the state-directory tests")
	}
	f, err := Load()
	out := map[string]string{"dir": Dir(), "device_id": f.DeviceID}
	if err != nil {
		out["load_error"] = err.Error()
	}
	raw, _ := json.Marshal(out)
	fmt.Printf("STATEDIR %s\n", raw)
}

func runStateHelper(t *testing.T, env []string) map[string]string {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestLinuxStateDirHelper$", "-test.count=1")
	cmd.Env = append([]string{linuxStateHelperEnv + "=1", "PATH=" + os.Getenv("PATH"), "TMPDIR=" + os.TempDir()}, env...)
	raw, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helper: %v\n%s", err, raw)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if rest, ok := strings.CutPrefix(line, "STATEDIR "); ok {
			var out map[string]string
			if err := json.Unmarshal([]byte(rest), &out); err != nil {
				t.Fatal(err)
			}
			return out
		}
	}
	t.Fatalf("helper printed no STATEDIR line:\n%s", raw)
	return nil
}

func TestLinuxStateDirIsVarLibNotTheHomeFolder(t *testing.T) {
	home := t.TempDir()
	old := filepath.Join(home, ".config", "ai-swg-pilot")
	if err := os.MkdirAll(old, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(old, "state.json"), []byte(`{"device_id":"from-home"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	got := runStateHelper(t, []string{"HOME=" + home})
	if got["dir"] != "/var/lib/amastan-agent" {
		t.Fatalf("state dir with no PILOT_STATE_DIR = %q, want /var/lib/amastan-agent (never a home folder)", got["dir"])
	}
	if got["device_id"] == "from-home" {
		t.Fatal("state was read from ~/.config/ai-swg-pilot: nothing may be taken from a home folder")
	}
}

func TestLinuxStateDirStillHonoursPILOT_STATE_DIR(t *testing.T) {
	dir := t.TempDir()
	got := runStateHelper(t, []string{"HOME=" + t.TempDir(), "PILOT_STATE_DIR=" + dir})
	if got["dir"] != dir {
		t.Fatalf("dir=%q want the PILOT_STATE_DIR the unit sets (%s)", got["dir"], dir)
	}
}

func TestLinuxEnsurePrivateDirCreatesItOwnerOnly(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "amastan-agent")
	if err := EnsurePrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("state dir mode %v, want a 0700 directory", fi.Mode())
	}
}

func TestLinuxEnsurePrivateDirTightensItsOwnWideDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "amastan-agent")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := EnsurePrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	fi, _ := os.Lstat(dir)
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("a 0755 state dir of this user must become 0700, got %v", fi.Mode().Perm())
	}
}

func TestLinuxEnsurePrivateDirRefusesASymlink(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "amastan-agent")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if err := EnsurePrivateDir(link); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("a symlinked state dir must be refused, got %v", err)
	}
}

func TestLinuxEnsurePrivateDirRefusesAFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "amastan-agent")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := EnsurePrivateDir(path); err == nil {
		t.Fatal("a file in place of the state dir must be refused")
	}
}

// A directory owned by someone else (root here, when the tests run as a user; any other user when
// the agent runs as root) is never taken over or loosened.
func TestLinuxEnsurePrivateDirRefusesSomeoneElsesDir(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("needs a directory owned by another user; the test runs as root")
	}
	err := EnsurePrivateDir("/usr/share")
	if err == nil || !strings.Contains(err.Error(), "owned by uid 0") {
		t.Fatalf("a dir owned by another user must be refused, got %v", err)
	}
}
