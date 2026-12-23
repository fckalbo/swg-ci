package update

// Ruling W9-1 NO-COMPOSE-CMD: a runtime.env without SWG_COMPOSE_CMD means "nothing to rebuild"
// only when the management egress is not on and no stored runtime argv exists, and that is logged.
// With the egress on, or a stored argv in a rollback slot, the missing line is an error: the update
// stops before compose up (Apply's undo runs before StackRestart).
//
// Where "the egress is on" comes from: AMASTAN_MGMT_EGRESS is decided per start by the prep and
// amastan-stack-up and never reaches amastan-priv, and an AMASTAN_* process-env read in product Go
// code must be on the test-gated list (diskencrypt/amastan-test-env-vars.list: stripped in
// production; "production paths use fixed install locations and state files"). So the update reads
// the host firewall's egress state file at its fixed path (/run/amastan/egress/mgmt-egress.json
// under the live root): present means the egress is in service on this box. A path it cannot stat
// cannot prove the egress is off: an error.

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

// liveRoot points the live root at a temp dir (no real /run is read) and returns it.
func liveRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	t.Setenv("AMASTAN_PRIV_LIVE_ROOT", root)
	return root
}

// egressStateFile writes the host firewall's egress state under the live root (state "ready").
func egressStateFile(t *testing.T, root string) string {
	t.Helper()
	return egressStateFileIn(t, root, `{"state": "ready", "src": "192.0.2.10", "subnet": "172.31.4.0/28"}`)
}

func egressStateFileIn(t *testing.T, root, body string) string {
	t.Helper()
	p := filepath.Join(root, "run/amastan/egress/mgmt-egress.json")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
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
	liveRoot(t)  // no egress state file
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

func TestNoComposeCmdWithTheEgressStateFileIsAnError(t *testing.T) {
	pointSlot(t)
	egressStateFile(t, liveRoot(t))
	rt, body := runtimeWithoutComposeCmd(t, "")
	mustRefuseMissingComposeCmd(t, rt, body, "the egress state file present (egress on)")
}

// Ruling W9-1 EGRESS-FAIL-CLOSED: the file in any state (a box whose firewall check failed
// writes not_ready) is an error; its content is never a way to a looser update path.
func TestNoComposeCmdWithTheEgressStateFileInAnyStateIsAnError(t *testing.T) {
	for _, body := range []string{
		`{"state": "not_ready", "not_ready_since": "2026-12-23T00:00:00Z", "src": null, "iface": null}`,
		`{"state": "degraded", "not_ready_since": "2026-12-23T00:00:00Z", "src": "192.0.2.10", "iface": "eth0"}`,
		`{"state": "off"}`,
		`not json`,
		``,
	} {
		t.Run(body, func(t *testing.T) {
			pointSlot(t)
			egressStateFileIn(t, liveRoot(t), body)
			rt, rtBody := runtimeWithoutComposeCmd(t, "")
			mustRefuseMissingComposeCmd(t, rt, rtBody, "the egress state file present ("+body+")")
		})
	}
}

// Review P4 (ruling W9-1 TEST-OVERRIDES): the refusal names the state it read, not "egress on".
func TestNoComposeCmdRefusalNamesTheEgressStateRead(t *testing.T) {
	for _, tc := range []struct{ body, want string }{
		{`{"state": "not_ready"}`, "egress state file present: not_ready"},
		{`{"state": "degraded"}`, "egress state file present: degraded"},
		{`{"state": "ready"}`, "egress state file present: ready"},
		{`{"src": "192.0.2.10"}`, "egress state file present: unknown"},
		{`not json`, "egress state file present: unknown"},
	} {
		t.Run(tc.want, func(t *testing.T) {
			pointSlot(t)
			egressStateFileIn(t, liveRoot(t), tc.body)
			rt, _ := runtimeWithoutComposeCmd(t, "")
			_, err := RebuildCommunityArgv(rt, t.TempDir())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want a refusal naming %q, got %v", tc.want, err)
			}
			if strings.Contains(err.Error(), "egress is on") {
				t.Fatalf("the refusal must not claim the egress is on: %v", err)
			}
		})
	}
}

// A state path that cannot be stat'ed cannot prove the egress is off.
func TestNoComposeCmdWithAnUnreadableEgressStatePathIsAnError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a 0000 directory: this case needs an unprivileged user")
	}
	pointSlot(t)
	root := liveRoot(t)
	dir := filepath.Join(root, "run/amastan/egress")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	rt, body := runtimeWithoutComposeCmd(t, "")
	mustRefuseMissingComposeCmd(t, rt, body, "an egress state path that cannot be read")
}

// The process environment is not a source (only the prep decides the switch, per start; the
// update never sees it): AMASTAN_MGMT_EGRESS=on there, with no state file and no stored argv,
// changes nothing. The state file is what makes it an error (the test above).
func TestNoComposeCmdIgnoresTheSwitchInTheProcessEnvironment(t *testing.T) {
	pointSlot(t)
	liveRoot(t)
	t.Setenv("AMASTAN_MGMT_EGRESS", "on")
	rt, _ := runtimeWithoutComposeCmd(t, "")
	if prev, err := RebuildCommunityArgv(rt, t.TempDir()); err != nil || prev != nil {
		t.Fatalf("the process env is not read: got %+v %v", prev, err)
	}
}

func TestNoComposeCmdWithEgressOnInRuntimeEnvIsAnError(t *testing.T) {
	pointSlot(t)
	liveRoot(t)
	rt, body := runtimeWithoutComposeCmd(t, "AMASTAN_MGMT_EGRESS=on\n")
	mustRefuseMissingComposeCmd(t, rt, body, "AMASTAN_MGMT_EGRESS=on (runtime.env)")
}

func TestNoComposeCmdWithAStoredArgvInTheRollbackPointIsAnError(t *testing.T) {
	pointSlot(t)
	liveRoot(t)
	slotWithPoint(t, rollbackPointName, keptArgvPoint)
	rt, body := runtimeWithoutComposeCmd(t, "")
	mustRefuseMissingComposeCmd(t, rt, body, "a stored argv in the rollback point")
}

func TestNoComposeCmdWithAStoredArgvInPreviousIsAnError(t *testing.T) {
	pointSlot(t)
	liveRoot(t)
	slotWithPoint(t, previousName, keptArgvPoint)
	rt, body := runtimeWithoutComposeCmd(t, "")
	mustRefuseMissingComposeCmd(t, rt, body, "a stored argv in previous/")
}

// A slot whose point.json cannot be read cannot prove "no stored argv": fail closed.
func TestNoComposeCmdWithAnUnreadableSlotIsAnError(t *testing.T) {
	pointSlot(t)
	liveRoot(t)
	slotWithPoint(t, previousName, `{"format": 1, "runtime_argv": `)
	rt, body := runtimeWithoutComposeCmd(t, "")
	mustRefuseMissingComposeCmd(t, rt, body, "an unreadable previous/point.json")
}
