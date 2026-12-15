package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestBackupAppearsInUsage(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := execute(nil, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("no-args exit=%d want 2", code)
	}
	out := stdout.String() + stderr.String()
	if !strings.Contains(out, "amastan backup") {
		t.Fatalf("usage must document backup subcommand; got:\n%s", out)
	}
}

// Separate from the root wantUsage golden (founder-gated): each backup verb once, and bare
// `amastan backup` exits 2 with usage naming those verbs on stderr.
func TestBackupRootUsageVerbsOnceAndBareNeedsSubverb(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := execute([]string{"help"}, &stdout, &stderr)
	if code != 0 || stderr.String() != "" {
		t.Fatalf("help: code=%d stderr=%q", code, stderr.String())
	}
	usageOut := stdout.String()
	backupLine := ""
	for _, line := range strings.Split(usageOut, "\n") {
		if strings.Contains(line, "amastan backup") {
			backupLine = line
			break
		}
	}
	if backupLine == "" {
		t.Fatalf("root usage missing amastan backup line:\n%s", usageOut)
	}
	for _, verb := range []string{"create", "list", "verify", "restore"} {
		if n := strings.Count(backupLine, verb); n != 1 {
			t.Errorf("backup usage line: verb %q appears %d times, want exactly 1:\n%s", verb, n, backupLine)
		}
	}

	stdout.Reset()
	stderr.Reset()
	code = execute([]string{"backup"}, &stdout, &stderr)
	if code != 2 {
		t.Fatalf("backup with no sub-verb: exit=%d want 2", code)
	}
	if stdout.String() != "" {
		t.Fatalf("backup with no sub-verb: want empty stdout, got %q", stdout.String())
	}
	errText := stderr.String()
	if errText == "" {
		t.Fatal("backup with no sub-verb: want usage on stderr, got empty")
	}
	for _, verb := range []string{"create", "list", "verify", "restore"} {
		if !strings.Contains(errText, verb) {
			t.Errorf("backup bare stderr missing verb %q: %q", verb, errText)
		}
	}
}

func TestBackupCreateHelp(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := execute([]string{"backup", "--help"}, &stdout, &stderr)
	combined := stdout.String() + stderr.String()
	if code != 0 && !strings.Contains(combined, "create") {
		t.Fatalf("backup help exit=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	if !strings.Contains(combined, "create") || !strings.Contains(combined, "verify") {
		t.Fatalf("backup help must list create and verify; got:\n%s", combined)
	}
}

// Shipped amastan backup verify talks to the sidecar API only — no local --dir / dir-mode path.
func TestShippedBackupVerifyCannotTakeDirPath(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := execute([]string{"backup", "verify", "--help"}, &stdout, &stderr)
	help := stdout.String() + stderr.String()
	if code != 0 {
		t.Fatalf("backup verify --help exit=%d out=%q", code, help)
	}
	lower := strings.ToLower(help)
	for _, banned := range []string{"--dir", "dir-mode", "fixture directory", "local fixture"} {
		if strings.Contains(lower, banned) {
			t.Fatalf("shipped verify help must not expose dir-mode (%q); got:\n%s", banned, help)
		}
	}

	stdout.Reset()
	stderr.Reset()
	code = execute([]string{"backup", "verify", "--dir", t.TempDir(), "swg-backup.json.gz"}, &stdout, &stderr)
	combined := stdout.String() + stderr.String()
	if code == 0 {
		t.Fatalf("shipped backup verify must not accept --dir; got exit 0 out=%q", combined)
	}
	if !strings.Contains(strings.ToLower(combined), "unknown") &&
		!strings.Contains(combined, "unknown flag") &&
		!strings.Contains(combined, "flag provided but not defined") {
		// cobra usually says "unknown flag: --dir"
		if !strings.Contains(combined, "--dir") {
			t.Fatalf("expected unknown --dir refusal, got exit=%d out=%q", code, combined)
		}
	}
}
