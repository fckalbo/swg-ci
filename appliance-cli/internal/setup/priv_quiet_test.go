package setup

import (
	"os/exec"
	"strings"
	"testing"
)

func TestRunPrivQuietFoldsLastLineIntoError(t *testing.T) {
	cmd := exec.Command("sh", "-c", "echo progress; echo 'first-boot-enrol: clevis token missing' >&2; exit 1")
	err := runPrivQuiet(cmd)
	if err == nil {
		t.Fatal("want error")
	}
	if !strings.HasPrefix(err.Error(), "first-boot-enrol: clevis token missing: ") {
		t.Fatalf("error = %q", err)
	}
}

func TestRunPrivQuietSilentFailureKeepsExitStatus(t *testing.T) {
	err := runPrivQuiet(exec.Command("sh", "-c", "exit 1"))
	if err == nil || err.Error() != "exit status 1" {
		t.Fatalf("error = %v", err)
	}
}

func TestRunPrivQuietSuccess(t *testing.T) {
	if err := runPrivQuiet(exec.Command("sh", "-c", "echo noisy; echo noisy >&2")); err != nil {
		t.Fatal(err)
	}
}
