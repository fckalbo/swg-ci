package update

// Ruling W9-1 NO-COMPOSE-CMD: a runtime.env without SWG_COMPOSE_CMD means "nothing to rebuild"
// only when AMASTAN_MGMT_EGRESS is not on and no stored runtime argv exists, and that is logged.
// With AMASTAN_MGMT_EGRESS=on, or a stored argv in a rollback slot, the missing line is an error:
// the update stops before compose up (Apply's undo runs before StackRestart).

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const keptArgvPoint = `{"format": 1, "task_id": "t1", "created_at": "2026-12-22T00:00:00Z", "files": [], "created_dirs": [],
  "runtime_argv": {"compose_cmd": "docker compose -p amastan-community -f docker-compose.yml --profile appliance"}}`

const noArgvPoint = `{"format": 1, "task_id": "t1", "created_at": "2026-12-22T00:00:00Z", "files": [], "created_dirs": []}`

// runtimeWithoutComposeCmd is a runtime.env that stores choices but no SWG_COMPOSE_CMD.
func runtimeWithoutComposeCmd(t *testing.T, extra string) (path, body string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "runtime.env")
	body = "ADMIN_UI_SCHEME='https'\nSWG_MGMT_IP='192.0.2.10'\n" + extra
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path, body
}

// slotWithPoint writes point.json into the named slot under a test update root.
func slotWithPoint(t *testing.T, name, body string) {
	t.Helper()
	slot := filepath.Join(Root(), name)
	if err := os.MkdirAll(slot, 0o700); err != nil {
		t.Fatal(err)
	}
	writePoint(t, slot, body)
}

// captureStderr runs fn and returns what it wrote on stderr.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	fn()
	os.Stderr = old
	_ = w.Close()
	out, _ := io.ReadAll(r)
	return string(out)
}

func mustRefuseMissingComposeCmd(t *testing.T, rt, body, why string) {
	t.Helper()
	prev, err := RebuildCommunityArgv(rt, t.TempDir())
	if err == nil {
		t.Fatalf("a missing SWG_COMPOSE_CMD with %s must stop the update (got prev %+v)", why, prev)
	}
	if !strings.Contains(err.Error(), keyComposeCmd) {
		t.Fatalf("the error does not name %s: %v", keyComposeCmd, err)
	}
	if after, rerr := os.ReadFile(rt); rerr != nil || string(after) != body {
		t.Fatalf("runtime.env changed by a refused rebuild: %v\n%s", rerr, after)
	}
}

func TestNoComposeCmdIsNothingToRebuildOnlyWhenEgressOffAndNoStoredArgv(t *testing.T) {
	pointSlot(t) // test update root; the rollback point slot exists, empty
	t.Setenv("AMASTAN_MGMT_EGRESS", "off")
	slotWithPoint(t, rollbackPointName, noArgvPoint)
	rt, body := runtimeWithoutComposeCmd(t, "")
	var prev *RuntimeArgv
	var err error
	logged := captureStderr(t, func() { prev, err = RebuildCommunityArgv(rt, t.TempDir()) })
	if err != nil || prev != nil {
		t.Fatalf("egress off, no stored argv: nothing to rebuild, got %+v %v", prev, err)
	}
	if !strings.Contains(logged, "no "+keyComposeCmd) && !strings.Contains(logged, "holds no "+keyComposeCmd) {
		t.Fatalf("the nothing-to-rebuild case must be logged, stderr: %q", logged)
	}
	if after, _ := os.ReadFile(rt); string(after) != body {
		t.Fatalf("runtime.env changed with nothing to rebuild:\n%s", after)
	}
}

func TestNoComposeCmdWithEgressOnInTheProcessIsAnError(t *testing.T) {
	pointSlot(t)
	t.Setenv("AMASTAN_MGMT_EGRESS", "on")
	rt, body := runtimeWithoutComposeCmd(t, "")
	mustRefuseMissingComposeCmd(t, rt, body, "AMASTAN_MGMT_EGRESS=on (process)")
}

func TestNoComposeCmdWithEgressOnInRuntimeEnvIsAnError(t *testing.T) {
	pointSlot(t)
	t.Setenv("AMASTAN_MGMT_EGRESS", "")
	rt, body := runtimeWithoutComposeCmd(t, "AMASTAN_MGMT_EGRESS=on\n")
	mustRefuseMissingComposeCmd(t, rt, body, "AMASTAN_MGMT_EGRESS=on (runtime.env)")
}

func TestNoComposeCmdWithAStoredArgvInTheRollbackPointIsAnError(t *testing.T) {
	pointSlot(t)
	t.Setenv("AMASTAN_MGMT_EGRESS", "off")
	slotWithPoint(t, rollbackPointName, keptArgvPoint)
	rt, body := runtimeWithoutComposeCmd(t, "")
	mustRefuseMissingComposeCmd(t, rt, body, "a stored argv in the rollback point")
}

func TestNoComposeCmdWithAStoredArgvInPreviousIsAnError(t *testing.T) {
	pointSlot(t)
	t.Setenv("AMASTAN_MGMT_EGRESS", "off")
	slotWithPoint(t, previousName, keptArgvPoint)
	rt, body := runtimeWithoutComposeCmd(t, "")
	mustRefuseMissingComposeCmd(t, rt, body, "a stored argv in previous/")
}

// A slot whose point.json cannot be read cannot prove "no stored argv": fail closed.
func TestNoComposeCmdWithAnUnreadableSlotIsAnError(t *testing.T) {
	pointSlot(t)
	t.Setenv("AMASTAN_MGMT_EGRESS", "off")
	slotWithPoint(t, previousName, `{"format": 1, "runtime_argv": `)
	rt, body := runtimeWithoutComposeCmd(t, "")
	mustRefuseMissingComposeCmd(t, rt, body, "an unreadable previous/point.json")
}
