package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

func TestCLIHelperProcess(t *testing.T) {
	if os.Getenv("AMASTAN_CLI_HELPER") != "1" {
		return
	}
	var args []string
	if err := json.Unmarshal([]byte(os.Getenv("AMASTAN_CLI_ARGS")), &args); err != nil {
		os.Exit(125)
	}
	// W9-SEC1 R4: the test values the helper is given (AMASTAN_ROOT, AMASTAN_SELFTEST_DISK_USED_PCT)
	// are honoured only under the disposable-VM marker.
	if m := os.Getenv("AMASTAN_CLI_HELPER_MARKER"); m != "" {
		diskencrypt.SetDisposableMarkerPathForTest(m)
	}
	os.Args = append([]string{"amastan"}, args...)
	main()
	os.Exit(0)
}

func TestRootHelpAndUsageExitCode(t *testing.T) {
	const wantUsage = `amastan — Amastan AI Secure Web Gateway appliance

Usage:
  amastan status [--json] [--root DIR] [--state-dir DIR]
  amastan selftest [--json] [--state-dir DIR] [--root DIR] [--sidecar NAME] [--no-save]
  amastan console [--once] [--no-color] [--root DIR] [--state-dir DIR] [--lang en|fr] [--refresh SEC]
  amastan setup [--once] [--step N] [--lang en|fr] [--no-color] [--from FILE] [--dry-run|--apply --confirm]
  amastan admin-ui show
  amastan admin-ui set --scheme https --confirm
  amastan admin-ui hatch --hours N
  amastan admin-ui name [NAME | --clear]
  amastan modules show
  amastan modules on|off ai_guard [--yes]
  amastan disk status [--json] [--root DIR]
  amastan backup create|list|verify FILE|restore FILE [--confirm]
  amastan tasks [--json] [--state running|waiting|failed|done|cancelled] [--since 24h|7d|30d] [--mine]
  amastan tasks show <id> [--json]
  amastan tasks follow <id>
  amastan update status|verify PATH|apply PATH|rollback [--json]
  amastan help
`
	for _, args := range [][]string{{"help"}, {"--help"}, {}} {
		stdout, stderr, code := runCLI(t, args, "", "")
		wantCode := 0
		if len(args) == 0 {
			wantCode = 2
		}
		if code != wantCode || stdout != wantUsage || stderr != "" {
			t.Errorf("args %q: code=%d stdout=%q stderr=%q", args, code, stdout, stderr)
		}
	}
}

func TestSelftestHelpFlagsOutputAndExitCodes(t *testing.T) {
	helpOut, helpErr, helpCode := runCLI(t, []string{"selftest", "--help"}, "", "")
	if helpCode != 0 || helpOut != "" {
		t.Fatalf("selftest --help: code=%d stdout=%q", helpCode, helpOut)
	}
	const wantSelftestHelp = "Usage of selftest:\n" +
		"  -json\n    \tprint the report as JSON\n" +
		"  -no-save\n    \tdo not write last.json / history\n" +
		"  -root string\n    \tproject directory (default \"/home/swg/swg-project\")\n" +
		"  -sidecar string\n    \tsidecar container for in-app checks\n" +
		"  -state-dir string\n    \twhere last.json and history/ go (default /var/lib/amastan/selftest, or <root>/var/selftest when not root)\n"
	if helpErr != wantSelftestHelp {
		t.Errorf("selftest help changed:\n got: %q\nwant: %q", helpErr, wantSelftestHelp)
	}

	root := t.TempDir()
	healthyOut, healthyErr, healthyCode := runCLI(t,
		[]string{"selftest", "--json", "--no-save", "--root", root, "--sidecar", "swg-project-sidecar-a-1"},
		root, "healthy")
	if healthyCode != 0 || healthyErr != "" {
		t.Fatalf("healthy selftest: code=%d stderr=%q", healthyCode, healthyErr)
	}
	var healthy struct {
		Layout  string         `json:"layout"`
		Summary map[string]int `json:"summary"`
		Checks  []struct {
			ID     string `json:"id"`
			Status string `json:"status"`
		} `json:"checks"`
	}
	if err := json.Unmarshal([]byte(healthyOut), &healthy); err != nil {
		t.Fatalf("selftest JSON output is invalid: %v: %s", err, healthyOut)
	}
	if healthy.Layout != "lite" || healthy.Summary["fail"] != 0 || len(healthy.Checks) == 0 {
		t.Fatalf("unexpected healthy selftest report: %+v", healthy)
	}
	if _, err := os.Stat(filepath.Join(root, "var", "selftest", "last.json")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("--no-save wrote a report (stat error: %v)", err)
	}

	tableOut, tableErr, tableCode := runCLI(t,
		[]string{"selftest", "--no-save", "--root", root}, root, "healthy")
	if tableCode != 0 || tableErr != "" {
		t.Fatalf("table selftest: code=%d stderr=%q", tableCode, tableErr)
	}
	for _, want := range []string{
		"PASS  ST-01  All services healthy",
		"SKIP  ST-02  Services bound",
		"management/data IPs unknown",
		"layout lite",
	} {
		if !strings.Contains(tableOut, want) {
			t.Errorf("table output missing %q: %s", want, tableOut)
		}
	}

	failedOut, failedErr, failedCode := runCLI(t,
		[]string{"selftest", "--json", "--no-save", "--root", root}, root, "failed")
	if failedCode != 1 || failedErr != "" {
		t.Fatalf("failing selftest: code=%d stderr=%q", failedCode, failedErr)
	}
	var failed struct {
		Summary map[string]int `json:"summary"`
	}
	if err := json.Unmarshal([]byte(failedOut), &failed); err != nil {
		t.Fatalf("failing selftest JSON output is invalid: %v: %s", err, failedOut)
	}
	if failed.Summary["fail"] == 0 {
		t.Fatalf("failing selftest returned exit 1 without a failing check: %+v", failed)
	}

	_, _, badFlagCode := runCLI(t, []string{"selftest", "--not-a-flag"}, root, "healthy")
	if badFlagCode != 2 {
		t.Errorf("unknown selftest flag: want exit 2, got %d", badFlagCode)
	}
}

func runCLI(t *testing.T, args []string, root, dockerState string) (string, string, int) {
	t.Helper()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	testArgs, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	binDir := t.TempDir()
	writeCommand(t, binDir, "docker", `#!/bin/sh
case "$1" in
  ps)
    if [ "$AMASTAN_TEST_DOCKER_STATE" = "failed" ]; then
      printf 'swg-project-sidecar-a-1\tExited (1) 1 minute ago\n'
    else
      printf 'swg-project-sidecar-a-1\tUp 3 hours (healthy)\n'
    fi
    ;;
  exec)
    printf '{"version":1,"checks":[{"id":"ST-07","title":"Database and cache reachable","status":"pass","detail":"ok"},{"id":"ST-09","title":"Licence valid","status":"pass","detail":"active"},{"id":"ST-06","title":"AI service ready","status":"skip","detail":"layout"},{"id":"ST-10","title":"Certificates not expiring","status":"pass","detail":"ok"},{"id":"ST-14","title":"Alert notification path configured","status":"warn","detail":"optional"},{"id":"ST-16","title":"No default or lab secrets","status":"pass","detail":"ok"}]}\n'
    ;;
  *)
    exit 2
    ;;
esac
`)
	writeCommand(t, binDir, "ss", "#!/bin/sh\nexit 0\n")
	writeCommand(t, binDir, "timedatectl", "#!/bin/sh\nprintf 'yes\\n'\n")
	writeCommand(t, binDir, "findmnt", "#!/bin/sh\nif [ \"$1\" = \"-n\" ]; then printf '/dev/sda1\\n'; else exit 1; fi\n")
	// Successful TYPE=part probe: root is not on LUKS (W4-HW-d r5). Missing lsblk is a
	// probe error and must not be treated as "not encrypted".
	writeCommand(t, binDir, "lsblk", "#!/bin/sh\ncase \"$*\" in *TYPE*) printf 'part\\n';; *) exit 0;; esac\n")
	writeCommand(t, binDir, "cryptsetup", "#!/bin/sh\nif [ \"$1\" = \"luksDump\" ] && [ \"$2\" = \"--dump-json-metadata\" ]; then printf '{\"keyslots\":{}}\\n'; exit 0; fi\nexit 1\n")

	cmd := exec.Command(executable, "-test.run=^TestCLIHelperProcess$")
	marker := filepath.Join(t.TempDir(), "disposable-vm-test")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmd.Env = []string{
		"AMASTAN_CLI_HELPER=1",
		"AMASTAN_CLI_HELPER_MARKER=" + marker,
		"AMASTAN_CLI_ARGS=" + string(testArgs),
		"AMASTAN_TEST_DOCKER_STATE=" + dockerState,
		"AMASTAN_SELFTEST_DISK_USED_PCT=42",
		"PATH=" + binDir,
		"SWG_LAYOUT=lite",
	}
	if root != "" {
		cmd.Env = append(cmd.Env, "AMASTAN_ROOT="+root)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err = cmd.Run()
	code := 0
	if err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("run CLI helper: %v", err)
		}
		code = exitErr.ExitCode()
	}
	return stdout.String(), stderr.String(), code
}

func writeCommand(t *testing.T, dir, name, contents string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0o700); err != nil {
		t.Fatal(err)
	}
}
