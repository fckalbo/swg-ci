//go:build linux

package linuxpolicy_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy"
	lt "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy/linuxpolicytest"
)

// W7-LINUX L2 N2 (parity row 8): pam_env strips a leading "export " when it reads
// /etc/environment, so `export https_proxy=…` after the agent's block overrides it. The read-back
// reads the file as pam_env does: it is reported as an override, and the foreign line is kept.
func TestProxyExportOverrideAfterTheBlockIsSeen(t *testing.T) {
	h, _ := lt.New(t)
	desktop(t, h.Root)
	if err := h.ApplyProxy(ctx, directPolicy()); err != nil {
		t.Fatal(err)
	}
	inPlace(t, h)
	foreign := "export https_proxy=\"http://203.0.113.1:3128\"\n"
	env := lt.ReadFile(t, h.Root, pEnv) + foreign
	lt.WriteFile(t, h.Root, pEnv, env)

	why := notInPlace(t, h)
	if !strings.Contains(strings.Join(why, " "), "https_proxy is overridden") {
		t.Fatalf("an exported override must be named as one: %v", why)
	}
	if err := h.ApplyProxy(ctx, directPolicy()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(lt.ReadFile(t, h.Root, pEnv), foreign) {
		t.Fatal("the foreign line is someone else's: it is kept, and the override stays reported")
	}
}

// W7-LINUX L2 N3 (rows 8, 10, 21, 18): every policy file and the ledger reach the disk before they
// replace the old file: the temporary file is synced before the rename, and the folder after it,
// so a power cut never leaves an empty /etc/environment or a ledger that lost what the agent added.
func TestPolicyWritesAreSyncedBeforeTheRenameAndTheFolderAfter(t *testing.T) {
	h, _ := lt.New(t)
	desktop(t, h.Root)
	var files, dirs []string
	restore := linuxpolicy.SetSyncForTest(
		func(tmp string) error {
			if _, err := os.Stat(tmp); err != nil {
				t.Errorf("synced after the rename (the temporary file is gone): %s", tmp)
			}
			files = append(files, filepath.Dir(tmp))
			return nil
		},
		func(dir string) error { dirs = append(dirs, dir); return nil })
	defer restore()

	if err := h.ApplyProxy(ctx, directPolicy()); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplyFirewall(ctx, firewallOrder()); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{pEnv, pKeyfile, pApt, pChrome, pFirefox} {
		dir := filepath.Join(h.Root, filepath.Dir(p))
		if !contains(files, dir) {
			t.Errorf("%s was renamed into place without a sync of its content (synced: %v)", p, files)
		}
		if !contains(dirs, dir) {
			t.Errorf("the folder of %s was not synced after the rename (synced: %v)", p, dirs)
		}
	}
	if !contains(files, h.StateDir) || !contains(dirs, h.StateDir) {
		t.Errorf("the ledger and the kept firewall script must be synced, and their folder: files %v dirs %v", files, dirs)
	}
}

func TestPolicyWriteWhoseSyncFailsLeavesTheOldFile(t *testing.T) {
	h, _ := lt.New(t)
	desktop(t, h.Root)
	restore := linuxpolicy.SetSyncForTest(
		func(string) error { return errors.New("input/output error") },
		func(string) error { return nil })
	defer restore()

	err := h.ApplyProxy(ctx, directPolicy())
	if err == nil || !strings.Contains(err.Error(), "input/output error") {
		t.Fatalf("a failed sync must fail the write and say why, got %v", err)
	}
	if got := lt.ReadFile(t, h.Root, pEnv); got != foreignEnv {
		t.Fatalf("/etc/environment must be the old file when its new content could not be synced:\n%s", got)
	}
	leftovers, _ := filepath.Glob(filepath.Join(h.Root, "etc", ".amastan-*"))
	if len(leftovers) != 0 {
		t.Fatalf("temporary files left behind: %v", leftovers)
	}
}

func contains(list []string, s string) bool {
	for _, l := range list {
		if l == s {
			return true
		}
	}
	return false
}
