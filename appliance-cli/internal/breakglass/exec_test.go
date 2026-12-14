package breakglass

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

func TestSystemctlDoesNotUsePATHHijack(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "evil-ran")
	evil := filepath.Join(dir, "systemctl")
	script := "#!/bin/sh\ntouch " + marker + "\nexit 0\n"
	if err := os.WriteFile(evil, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+":/usr/bin:/bin")
	if _, err := os.Stat(binSystemctl); os.IsNotExist(err) {
		t.Skip("no " + binSystemctl + " on test host")
	}
	_ = runSystemctl("--version")
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("fake systemctl on PATH was executed (must use absolute path)")
	}
}

func TestCloseMasksSSHSocketAndService(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "disposable-vm-test")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	dir := t.TempDir()
	t.Setenv("AMASTAN_BREAKGLASS_SSH_CTL", "")
	logPath := filepath.Join(dir, "log")
	recorder := filepath.Join(dir, "systemctl")
	if err := os.WriteFile(recorder, []byte("#!/bin/sh\necho \"$@\" >> "+logPath+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AMASTAN_BREAKGLASS_SYSTEMCTL", recorder)
	if err := CloseSSH(); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	s := string(body)
	for _, need := range []string{"mask", "ssh.service", "ssh.socket"} {
		if !strings.Contains(s, need) {
			t.Fatalf("log=%q missing %q", s, need)
		}
	}
}
