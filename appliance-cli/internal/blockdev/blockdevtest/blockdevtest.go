// Package blockdevtest installs the built-appliance block-device fixture (tests/fixtures/blockdev) for tests:
// fake lsblk/findmnt/cryptsetup on PATH that answer like util-linux 2.39.3 did on proof33, and a fake
// /sys/class/block tree. Test-only; never imported by product code.
package blockdevtest

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/blockdev"
)

// FixtureDir is tests/fixtures/blockdev in the repository.
func FixtureDir(t testing.TB) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("blockdevtest: cannot locate source file")
	}
	return filepath.Join(filepath.Dir(file), "..", "..", "..", "..", "tests", "fixtures", "blockdev")
}

// Install puts the fake tools first on PATH and points blockdev.SysClassBlock at a fresh fake sysfs.
func Install(t testing.TB) {
	t.Helper()
	install(t, "make-sysfs.sh")
}

// InstallHostile is Install with make-hostile-sysfs.sh: dm-1's slave entry and vda3's disk directory are
// both named name.
func InstallHostile(t testing.TB, name string) {
	t.Helper()
	install(t, "make-hostile-sysfs.sh", name)
}

func install(t testing.TB, script string, args ...string) {
	t.Helper()
	fx := FixtureDir(t)
	root := t.TempDir()
	argv := append([]string{filepath.Join(fx, script), root}, args...)
	if out, err := exec.Command("bash", argv...).CombinedOutput(); err != nil {
		t.Fatalf("%s: %v: %s", script, err, out)
	}
	t.Setenv("PATH", filepath.Join(fx, "bin")+string(os.PathListSeparator)+os.Getenv("PATH"))
	old := blockdev.SysClassBlock
	blockdev.SysClassBlock = filepath.Join(root, "sys", "class", "block")
	t.Cleanup(func() { blockdev.SysClassBlock = old })
}
