package tray

import (
	"os"
	"path/filepath"
	"testing"
)

// W6F-INSTALL-R5 (P2, F-227): the installer locks the state folder (SYSTEM and Administrators write,
// Users read: the service trusts state.json) and creates one folder the interactive user may write,
// "user", for the tray's own files. The tray's open-ui request and tray.log live there, never next
// to state.json. SWG-Agent-Common.ps1 ($script:SWGUserDirName, Start-SWGTrayNow) and
// Start-SWG-Tray.bat write the same paths (tests/pilot/test_swg_agent_silent_install.sh).
func TestTrayFilesLiveInTheUserFolder(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PILOT_STATE_DIR", dir)
	user := filepath.Join(dir, "user")
	if got := openRequestPath(); got != filepath.Join(user, "open-ui") {
		t.Fatalf("open-ui request: %s, want %s", got, filepath.Join(user, "open-ui"))
	}
	if got := trayLogPath(); got != filepath.Join(user, "tray.log") {
		t.Fatalf("tray.log: %s, want %s", got, filepath.Join(user, "tray.log"))
	}

	// After the install: the user folder exists and the state folder is read-only for the user.
	if err := os.Mkdir(user, 0o755); err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		if err := os.Chmod(dir, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	}
	if err := writeOpenRequest("software"); err != nil {
		t.Fatalf("the tray's open-ui request: %v", err)
	}
	f := openTrayLog()
	if f == nil {
		t.Fatal("tray.log could not be opened in the user folder")
	}
	_ = f.Close()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if e.Name() != "user" {
			t.Fatalf("the tray wrote %s next to state.json, want only the user folder", e.Name())
		}
	}
	got, err := os.ReadFile(filepath.Join(user, "open-ui"))
	if err != nil || string(got) != "software" {
		t.Fatalf("open-ui in the user folder: %q %v", got, err)
	}
}
