package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// B7.4: setup.done must not exist while the stack is starting. Before, it was
// written first, so a power cut during the first start left Setup "done".
func TestSetupFinishWritesDoneOnlyAfterStackStarted(t *testing.T) {
	restoreEnvAfterRun(t)
	root := livePrivTestRoot(t)
	done := filepath.Join(root, "etc/amastan/setup.done")
	pending := filepath.Join(root, SetupStackStartMarker)
	sawPending := false
	testStackStarter = func() error {
		if _, err := os.Stat(done); err == nil {
			return errors.New("setup.done exists while the stack is still starting")
		}
		_, err := os.Stat(pending)
		sawPending = err == nil
		return nil
	}
	t.Cleanup(func() { testStackStarter = nil })
	if code := run([]string{"setup-finish"}); code != 0 {
		body, _ := os.ReadFile(filepath.Join(root, "priv.log"))
		t.Fatalf("setup-finish code=%d\n%s", code, body)
	}
	if !sawPending {
		t.Fatal("the stack must be allowed to start via the /run marker")
	}
	if _, err := os.Stat(done); err != nil {
		t.Fatal("setup.done must exist after a successful start")
	}
	if _, err := os.Stat(pending); !os.IsNotExist(err) {
		t.Fatal("the /run start marker must be removed")
	}
}

// Simulated power cut: the start never returns. Nothing persistent says "done".
func TestSetupFinishPowerCutLeavesSetupNotDone(t *testing.T) {
	restoreEnvAfterRun(t)
	root := livePrivTestRoot(t)
	done := filepath.Join(root, "etc/amastan/setup.done")
	testStackStarter = func() error {
		if _, err := os.Stat(done); err == nil {
			t.Error("power cut now would leave setup.done on disk")
		}
		return errors.New("power cut")
	}
	t.Cleanup(func() { testStackStarter = nil })
	_ = run([]string{"setup-finish"})
	if _, err := os.Stat(done); !os.IsNotExist(err) {
		t.Fatal("setup.done must not exist")
	}
}

// The unit must start on the /run marker during Setup and on setup.done afterwards,
// and only the /run marker (tmpfs) may gate the first start.
func TestStackUnitConditions(t *testing.T) {
	body, err := os.ReadFile(filepath.Join("..", "..", "..", "packaging", "image", "files", "amastan-stack.service"))
	if err != nil {
		t.Fatal(err)
	}
	unit := string(body)
	for _, want := range []string{
		"ConditionPathExists=|/etc/amastan/setup.done",
		"ConditionPathExists=|" + SetupStackStartMarker,
	} {
		if !strings.Contains(unit, want) {
			t.Fatalf("amastan-stack.service lacks %q", want)
		}
	}
	if strings.Contains(unit, "ConditionPathExists=/etc/amastan/setup.done") {
		t.Fatal("a non-triggering setup.done condition would block the first start")
	}
	if !strings.HasPrefix(SetupStackStartMarker, "/run/") {
		t.Fatal("the start marker must be on tmpfs (/run)")
	}
}
