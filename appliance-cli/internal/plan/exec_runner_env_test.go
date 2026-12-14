package plan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

func TestExecRunnerDoesNotInheritPATHPriv(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "disposable-vm-test")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	log := filepath.Join(dir, "env.log")
	bin := filepath.Join(dir, "amastan-priv")
	script := "#!/bin/sh\necho \"PATH=$PATH\" >" + log + "\nexit 0\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	evil := filepath.Join(dir, "hostnamectl")
	_ = os.WriteFile(evil, []byte("#!/bin/sh\nexit 1\n"), 0o755)
	t.Setenv("PATH", dir+":/usr/bin")
	t.Setenv("AMASTAN_PRIV_BIN", bin)

	r := &ExecRunner{Bin: ResolvePrivBin()}
	if err := r.Run("set-hostname", "x"); err != nil {
		// verb may fail parse in mock; just invoke with harmless verb
		_ = err
	}
	// Re-run mock that accepts any argv0 as priv
	mock := filepath.Join(dir, "priv2.sh")
	_ = os.WriteFile(mock, []byte("#!/bin/sh\necho \"PATH=$PATH\" >>"+log+"\nexit 0\n"), 0o755)
	r2 := &ExecRunner{Bin: mock}
	if err := r2.Run("runtime-set", "START_POLICY=recommended"); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), dir) {
		t.Fatalf("child inherited attacker PATH: %s", body)
	}
	if !strings.Contains(string(body), "/usr/sbin:/usr/bin:/sbin:/bin") {
		t.Fatalf("want clean PATH in child: %s", body)
	}
}
