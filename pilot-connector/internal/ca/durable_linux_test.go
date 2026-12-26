//go:build linux

package ca

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// W7-LINUX L3 T1 (row 9): the CA anchor files and the Firefox policy reach the disk before they
// replace the old file: the temporary file is synced before the rename, the folder after it. A
// sync that fails leaves the old file.

func useSync(t *testing.T, file func(tmp string) error, dir func(string) error) {
	t.Helper()
	oldFile, oldDir := syncFile, syncDir
	syncFile = func(f *os.File) error { return file(f.Name()) }
	syncDir = dir
	t.Cleanup(func() { syncFile, syncDir = oldFile, oldDir })
}

func TestLinuxTrustWritesAreSyncedBeforeTheRenameAndTheFolderAfter(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policies.json")
	var order []string
	useSync(t,
		func(tmp string) error {
			if _, err := os.Stat(tmp); err != nil {
				t.Errorf("synced after the rename: %s", tmp)
			}
			if _, err := os.Stat(path); err == nil {
				t.Errorf("the new file was in place before its content was synced")
			}
			order = append(order, "file")
			return nil
		},
		func(d string) error {
			if d != dir {
				t.Errorf("synced folder %s, want %s", d, dir)
			}
			if _, err := os.Stat(path); err != nil {
				t.Errorf("the folder must be synced after the rename: %v", err)
			}
			order = append(order, "dir")
			return nil
		})
	if err := writeFileAtomic(path, []byte("{}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if strings.Join(order, ",") != "file,dir" {
		t.Fatalf("sync order %v, want the file before the rename, then the folder", order)
	}
}

func TestLinuxTrustWriteWhoseSyncFailsLeavesTheOldFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "amastan-ca.crt")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	useSync(t, func(string) error { return errors.New("input/output error") }, func(string) error { return nil })
	err := writeFileAtomic(path, []byte("new"), 0o644)
	if err == nil || !strings.Contains(err.Error(), "input/output error") {
		t.Fatalf("a failed sync must fail the write, got %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != "old" {
		t.Fatalf("the old file must stay, got %q", got)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".amastan-*")); len(left) != 0 {
		t.Fatalf("temporary files left behind: %v", left)
	}
}
