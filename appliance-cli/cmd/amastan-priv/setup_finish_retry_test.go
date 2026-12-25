package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// r1-rc8 review B4: a failed stack start must leave Apply re-runnable.
func TestSetupFinishRemovesMarkerWhenStackFails(t *testing.T) {
	restoreEnvAfterRun(t)
	root := livePrivTestRoot(t)
	testStackStarter = func() error { return errors.New("compose up failed") }
	t.Cleanup(func() { testStackStarter = nil })
	if code := run([]string{"setup-finish"}); code == 0 {
		t.Fatal("setup-finish should fail when the stack does not start")
	}
	if _, err := os.Stat(filepath.Join(root, "etc/amastan/setup.done")); !os.IsNotExist(err) {
		t.Fatalf("setup.done must be removed after a failed start (err=%v)", err)
	}
	// Apply can be re-run: first-boot verbs are not refused.
	testStackStarter = func() error { return nil }
	if code := run([]string{"setup-finish"}); code != 0 {
		t.Fatalf("retry: code=%d", code)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/amastan/setup.done")); err != nil {
		t.Fatal("setup.done should exist after a successful start")
	}
}
