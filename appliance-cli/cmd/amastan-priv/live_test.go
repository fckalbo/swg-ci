package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// W1-D (F-004): host-firewall-apply runs the shipped script with "apply --wait 15": it waits a
// little for a late data address, then loads what it can (review P2-3).
func TestHostFirewallApplyRunsShippedScript(t *testing.T) {
	restoreEnvAfterRun(t)
	root := livePrivTestRoot(t)
	var gotScript string
	var gotArgs []string
	testHostFirewall = func(script string, args []string) (int, string) {
		gotScript, gotArgs = script, append([]string{}, args...)
		return 0, ""
	}
	t.Cleanup(func() { testHostFirewall = nil })
	if code := run([]string{"host-firewall-apply"}); code != 0 {
		t.Fatalf("code=%d", code)
	}
	want := filepath.Join(root, "opt/amastan/packaging/host/firewall/amastan-host-firewall.sh")
	if gotScript != want {
		t.Fatalf("script %q, want %q", gotScript, want)
	}
	if strings.Join(gotArgs, " ") != "apply --wait 15" {
		t.Fatalf("args %q, want [apply --wait 15]", gotArgs)
	}
}

func TestHostFirewallApplyRefusesArgumentsAndReportsFailure(t *testing.T) {
	restoreEnvAfterRun(t)
	livePrivTestRoot(t)
	called := false
	testHostFirewall = func(string, []string) (int, string) {
		called = true
		return 1, "iptables-restore --test rejected the rule set; previous rules kept"
	}
	t.Cleanup(func() { testHostFirewall = nil })
	if code := run([]string{"host-firewall-apply", "--dry-run"}); code != 2 || called {
		t.Fatalf("extra argument: code=%d called=%v", code, called)
	}
	if code := run([]string{"host-firewall-apply"}); code != 1 || !called {
		t.Fatalf("failing script: code=%d called=%v, want 1", code, called)
	}
}

// Review P2-3: a plane still waiting for its address (script exit 3) is not a Setup failure:
// the baseline and the other plane are loaded and the check timer opens it later.
func TestHostFirewallApplyWaitingPlaneIsNotAFailure(t *testing.T) {
	restoreEnvAfterRun(t)
	livePrivTestRoot(t)
	testHostFirewall = func(string, []string) (int, string) {
		return 3, "WAITING: data plane closed: data address 10.0.3.15 is on no interface"
	}
	t.Cleanup(func() { testHostFirewall = nil })
	if code := run([]string{"host-firewall-apply"}); code != 0 {
		t.Fatalf("waiting plane: code=%d, want 0", code)
	}
	testHostFirewall = func(string, []string) (int, string) { return 2, "INVALID: same address" }
	if code := run([]string{"host-firewall-apply"}); code != 1 {
		t.Fatalf("invalid env: code=%d, want 1", code)
	}
}

func markSetupDone(t *testing.T, root string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, "etc/amastan"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/amastan/setup.done"), []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Review P2-2: after Setup, a plane address changed over the SSH gate (runtime-set) re-applies
// the host firewall in the same operation; if that fails the change is undone and reported.
func TestRuntimeSetPlaneAddressReappliesFirewallAfterSetup(t *testing.T) {
	restoreEnvAfterRun(t)
	root := livePrivTestRoot(t)
	var calls [][]string
	testHostFirewall = func(_ string, args []string) (int, string) {
		calls = append(calls, append([]string{}, args...))
		return 0, ""
	}
	t.Cleanup(func() { testHostFirewall = nil })
	// Before Setup: Setup itself calls host-firewall-apply; runtime-set does not.
	if code := run([]string{"runtime-set", "SWG_MGMT_IP=10.0.2.15"}); code != 0 || len(calls) != 0 {
		t.Fatalf("before setup.done: code=%d calls=%v", code, calls)
	}
	markSetupDone(t, root)
	for _, kv := range []string{"SWG_MGMT_IP=10.0.2.20", "SWG_DATA_IP=10.0.3.20", "ADMIN_UI_SCHEME=http"} {
		calls = nil
		if code := run([]string{"runtime-set", kv}); code != 0 {
			t.Fatalf("%s: code=%d", kv, code)
		}
		if len(calls) != 1 || calls[0][0] != "apply" {
			t.Fatalf("%s: firewall calls %v, want one apply", kv, calls)
		}
	}
	calls = nil
	if code := run([]string{"runtime-set", "FAIL_MODE=open"}); code != 0 || len(calls) != 0 {
		t.Fatalf("unrelated key: code=%d calls=%v", code, calls)
	}
	calls = nil
	if code := run([]string{"runtime-set", "SWG_MGMT_IP=10.0.2.20"}); code != 0 || len(calls) != 0 {
		t.Fatalf("unchanged value: code=%d calls=%v", code, calls)
	}
}

func TestRuntimeSetUndoneWhenFirewallReapplyFails(t *testing.T) {
	restoreEnvAfterRun(t)
	root := livePrivTestRoot(t)
	testHostFirewall = func(string, []string) (int, string) { return 0, "" }
	t.Cleanup(func() { testHostFirewall = nil })
	if code := run([]string{"runtime-set", "SWG_MGMT_IP=10.0.2.15"}); code != 0 {
		t.Fatalf("seed: code=%d", code)
	}
	markSetupDone(t, root)
	envPath := filepath.Join(root, "etc/amastan/runtime.env")
	before, _ := os.ReadFile(envPath)
	testHostFirewall = func(string, []string) (int, string) { return 1, "iptables-restore failed" }
	if code := run([]string{"runtime-set", "SWG_MGMT_IP=10.0.2.99"}); code != 1 {
		t.Fatalf("failing re-apply: code=%d, want 1", code)
	}
	after, _ := os.ReadFile(envPath)
	if string(after) != string(before) {
		t.Fatalf("runtime.env not restored:\nbefore %q\nafter  %q", before, after)
	}
}

// Review P2-2: netplan-apply after Setup re-applies the firewall before netplan try is confirmed;
// a failed re-apply reverts the network change (netplan try is rejected) and fails the verb.
func netplanTryFixture(t *testing.T) (root, logPath string) {
	t.Helper()
	root = livePrivTestRoot(t)
	logPath = filepath.Join(root, "try.log")
	probeMarker := filepath.Join(root, "probe.done")
	tryReady := filepath.Join(root, "netplan-try.ready")
	script := filepath.Join(root, "fake-netplan.sh")
	// The caller signals as soon as it sees the ready file, so the traps are installed before the
	// file appears. The pause after the touch holds that window open (as a loaded host does), so a
	// trap moved after the ready file fails every time.
	body := "#!/bin/sh\n" +
		"case \"$1\" in\n" +
		"try)\n  echo waiting >>\"" + logPath + "\"\n  sleep 1\n" +
		"  trap 'echo confirmed >>\"" + logPath + "\"; exit 0' USR1\n" +
		"  trap 'echo rejected >>\"" + logPath + "\"; exit 1' INT\n" +
		"  touch \"" + tryReady + "\"\n" +
		"  sleep 1\n" +
		"  while true; do sleep 1; done ;;\n" +
		"generate|apply) ;;\n" +
		"*) exit 1;;\n" +
		"esac\n"
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Join(root, "run", "amastan")
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(stateDir, "probe-gateway"), []byte("192.0.2.1\n"), 0o644)
	_ = os.WriteFile(filepath.Join(stateDir, "probe-mgmt"), []byte("192.0.2.10\n"), 0o644)
	_ = os.WriteFile(filepath.Join(stateDir, "netplan-desired.yaml"), []byte("network:\n  version: 2\n"), 0o644)
	t.Setenv("AMASTAN_APPLY_STATEDIR", stateDir)
	t.Setenv("AMASTAN_NETPLAN_BIN", script)
	t.Setenv("AMASTAN_NETPLAN_TRY_READY", tryReady)
	t.Setenv("AMASTAN_PROBE_MARKER", probeMarker)
	if err := liveNetplanWrite("/etc/netplan/99-amastan.yaml"); err != nil {
		t.Fatal(err)
	}
	return root, logPath
}

func TestNetplanApplyAfterSetupReappliesFirewallBeforeConfirm(t *testing.T) {
	root, logPath := netplanTryFixture(t)
	markSetupDone(t, root)
	var sawLog string
	testHostFirewall = func(_ string, args []string) (int, string) {
		b, _ := os.ReadFile(logPath)
		sawLog = string(b)
		return 3, "WAITING: management plane closed"
	}
	t.Cleanup(func() { testHostFirewall = nil })
	if err := liveNetplanApply("/etc/netplan/99-amastan.yaml"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sawLog, "waiting") || strings.Contains(sawLog, "confirmed") {
		t.Fatalf("firewall must run while netplan try waits, before the confirm; log then: %q", sawLog)
	}
	b, _ := os.ReadFile(logPath)
	if !strings.Contains(string(b), "confirmed") {
		t.Fatalf("netplan try not confirmed: %s", b)
	}
}

func TestNetplanApplyRevertedWhenFirewallReapplyFails(t *testing.T) {
	root, logPath := netplanTryFixture(t)
	markSetupDone(t, root)
	testHostFirewall = func(string, []string) (int, string) { return 1, "iptables-restore failed" }
	t.Cleanup(func() { testHostFirewall = nil })
	err := liveNetplanApply("/etc/netplan/99-amastan.yaml")
	if err == nil || !strings.Contains(err.Error(), "firewall") {
		t.Fatalf("want a firewall error, got %v", err)
	}
	b, _ := os.ReadFile(logPath)
	if !strings.Contains(string(b), "rejected") || strings.Contains(string(b), "confirmed") {
		t.Fatalf("netplan try must be rejected (reverted): %s", b)
	}
}

func TestNetplanApplyBeforeSetupLeavesTheFirewallToSetup(t *testing.T) {
	_, _ = netplanTryFixture(t)
	called := false
	testHostFirewall = func(string, []string) (int, string) { called = true; return 0, "" }
	t.Cleanup(func() { testHostFirewall = nil })
	if err := liveNetplanApply("/etc/netplan/99-amastan.yaml"); err != nil {
		t.Fatal(err)
	}
	if called {
		t.Fatal("before setup.done FullApply runs host-firewall-apply itself; netplan-apply must not")
	}
}

// Review P3-3: a staging path with ".." is refused before anything is read or deleted.
func TestGrubPasswordInstallRefusesDotDotAndDeletesNothing(t *testing.T) {
	restoreEnvAfterRun(t)
	root, _ := grubRoot(t, true)
	victim := filepath.Join(root, "etc/hostname")
	if err := os.WriteFile(victim, []byte("swg01\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, verb := range []string{"grub-password-install", "console-password-install"} {
		if code := run([]string{verb, "/run/amastan/../../etc/hostname"}); code != 2 {
			t.Fatalf("%s with ..: code=%d, want 2", verb, code)
		}
	}
	if _, err := os.Stat(victim); err != nil {
		t.Fatalf("file outside /run/amastan deleted: %v", err)
	}
}

const grubFixtureHash = "grub.pbkdf2.sha512.10000.000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F202122232425262728292A2B2C2D2E2F303132333435363738393A3B3C3D3E3F.B0B276429AF3AA88A43212F7E590D05C740B2BA048A6FE34C23EA55D8832E1C0C1BEC651D80E0D34AAB97A70A7477618EBE351E3CE181132451A0A53474EB1CA"

// grubRoot seeds a live root like the image: 10_linux marked --unrestricted and the build's lock.
func grubRoot(t *testing.T, unrestricted bool) (root, staging string) {
	t.Helper()
	root = livePrivTestRoot(t)
	class := `CLASS="--class gnu-linux --class gnu --class os"`
	if unrestricted {
		class = `CLASS="--class gnu-linux --class gnu --class os --unrestricted"`
	}
	for dir, mode := range map[string]os.FileMode{"etc/grub.d": 0o755, "run/amastan": 0o700} {
		if err := os.MkdirAll(filepath.Join(root, dir), mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "etc/grub.d/10_linux"), []byte("#! /bin/sh\n"+class+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if unrestricted {
		if err := os.WriteFile(filepath.Join(root, "etc/grub.d/01_amastan_users"), []byte("build lock\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	staging = "/run/amastan/grub-password.staging"
	if err := os.WriteFile(filepath.Join(root, staging), []byte(grubFixtureHash+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return root, staging
}

func TestGrubPasswordInstallReplacesTheBuildLock(t *testing.T) {
	restoreEnvAfterRun(t)
	root, staging := grubRoot(t, true)
	updated := 0
	testUpdateGrub = func() error { updated++; return nil }
	t.Cleanup(func() { testUpdateGrub = nil })
	if code := run([]string{"grub-password-install", staging}); code != 0 {
		t.Fatalf("code=%d", code)
	}
	dest := filepath.Join(root, "etc/grub.d/01_amastan_users")
	fi, err := os.Stat(dest)
	if err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("dest: %v %v", fi, err)
	}
	body, _ := os.ReadFile(dest)
	if string(body) != grubUsersBody(grubFixtureHash) {
		t.Fatalf("body:\n%s", body)
	}
	if updated != 1 {
		t.Fatalf("update-grub ran %d times", updated)
	}
	if _, err := os.Stat(filepath.Join(root, staging)); !os.IsNotExist(err) {
		t.Fatal("staging must be removed")
	}
	// The image build writes the same body (scripts/productization/install-host-branding.sh).
	script := filepath.Join("..", "..", "..", "scripts", "productization", "install-host-branding.sh")
	out, err := exec.Command("bash", "-c", `eval "$(sed -n '/^grub_users_script() {$/,/^}$/p' "$1")"; grub_users_script "$2"`, "_", script, grubFixtureHash).Output()
	if err != nil {
		t.Fatalf("install-host-branding.sh grub_users_script: %v", err)
	}
	if string(out) != string(body) {
		t.Fatalf("image build and Setup write different GRUB lock bodies:\nbuild:\n%s\nsetup:\n%s", out, body)
	}
}

func TestGrubPasswordInstallRestoresTheLockWhenUpdateGrubFails(t *testing.T) {
	restoreEnvAfterRun(t)
	root, staging := grubRoot(t, true)
	testUpdateGrub = func() error { return errors.New("grub-mkconfig: syntax error") }
	t.Cleanup(func() { testUpdateGrub = nil })
	if code := run([]string{"grub-password-install", staging}); code != 1 {
		t.Fatalf("code=%d, want 1", code)
	}
	body, _ := os.ReadFile(filepath.Join(root, "etc/grub.d/01_amastan_users"))
	if string(body) != "build lock\n" {
		t.Fatalf("previous lock not restored: %q", body)
	}
}

func TestGrubPasswordInstallRefusesBadInput(t *testing.T) {
	restoreEnvAfterRun(t)
	root, staging := grubRoot(t, true)
	testUpdateGrub = func() error { t.Fatal("update-grub must not run"); return nil }
	t.Cleanup(func() { testUpdateGrub = nil })
	if err := os.WriteFile(filepath.Join(root, staging), []byte("hunter2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"grub-password-install", staging}); code != 1 {
		t.Fatalf("cleartext staging: code=%d, want 1", code)
	}
	if code := run([]string{"grub-password-install", "/etc/shadow"}); code != 2 {
		t.Fatalf("path outside /run/amastan: code=%d, want 2", code)
	}
	body, _ := os.ReadFile(filepath.Join(root, "etc/grub.d/01_amastan_users"))
	if string(body) != "build lock\n" {
		t.Fatalf("lock changed: %q", body)
	}
}

func TestGrubPasswordInstallLeavesAnUnlockedImageAlone(t *testing.T) {
	restoreEnvAfterRun(t)
	root, staging := grubRoot(t, false)
	testUpdateGrub = func() error { t.Fatal("update-grub must not run"); return nil }
	t.Cleanup(func() { testUpdateGrub = nil })
	if code := run([]string{"grub-password-install", staging}); code != 0 {
		t.Fatalf("code=%d", code)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/grub.d/01_amastan_users")); !os.IsNotExist(err) {
		t.Fatal("no --unrestricted entries: writing a superuser would make every boot ask for a password")
	}
}

func TestGrubPasswordInstallRefusedAfterSetup(t *testing.T) {
	restoreEnvAfterRun(t)
	root, staging := grubRoot(t, true)
	if err := os.MkdirAll(filepath.Join(root, "etc/amastan"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/amastan/setup.done"), []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"grub-password-install", staging}); code != 1 {
		t.Fatalf("after setup.done: code=%d, want 1", code)
	}
}

// W1-D re-review N1: an operation started over the SSH gate or the Admin UI must never move the
// management plane from open to waiting. The re-apply asks the script to refuse that
// (--keep-mgmt-open, exit 4); the verb then fails, says why and rolls the change back.
func TestRuntimeSetRefusedWhenItWouldCloseManagement(t *testing.T) {
	restoreEnvAfterRun(t)
	root := livePrivTestRoot(t)
	testHostFirewall = func(string, []string) (int, string) { return 0, "" }
	t.Cleanup(func() { testHostFirewall = nil })
	if code := run([]string{"runtime-set", "SWG_MGMT_IP=10.0.2.15"}); code != 0 {
		t.Fatalf("seed: code=%d", code)
	}
	markSetupDone(t, root)
	envPath := filepath.Join(root, "etc/amastan/runtime.env")
	before, _ := os.ReadFile(envPath)
	var gotArgs []string
	testHostFirewall = func(_ string, args []string) (int, string) {
		gotArgs = append([]string{}, args...)
		return 4, "REFUSED: management plane would close: management address 10.0.2.99 is on no interface"
	}
	err := liveRuntimeSet("SWG_MGMT_IP=10.0.2.99")
	if err == nil || !strings.Contains(err.Error(), "management plane") {
		t.Fatalf("want a refusal naming the management plane, got %v", err)
	}
	if !containsArg(gotArgs, "--keep-mgmt-open") {
		t.Fatalf("re-apply over the gate must pass --keep-mgmt-open: %q", gotArgs)
	}
	after, _ := os.ReadFile(envPath)
	if string(after) != string(before) {
		t.Fatalf("runtime.env not restored:\nbefore %q\nafter  %q", before, after)
	}
}

func containsArg(args []string, want string) bool {
	for _, a := range args {
		if a == want {
			return true
		}
	}
	return false
}

// The Setup console keeps the ability to set any address: host-firewall-apply does not guard.
func TestHostFirewallApplyFromSetupDoesNotGuardManagement(t *testing.T) {
	restoreEnvAfterRun(t)
	livePrivTestRoot(t)
	var gotArgs []string
	testHostFirewall = func(_ string, args []string) (int, string) {
		gotArgs = args
		return 3, "WAITING: management plane closed"
	}
	t.Cleanup(func() { testHostFirewall = nil })
	if code := run([]string{"host-firewall-apply"}); code != 0 {
		t.Fatalf("code=%d", code)
	}
	if containsArg(gotArgs, "--keep-mgmt-open") {
		t.Fatalf("Setup must not pass --keep-mgmt-open: %q", gotArgs)
	}
}

// N1(b): netplan-apply of a new management address writes that address to runtime.env in the
// same step, so the firewall is rendered from the address being applied; a refusal (exit 4)
// rejects netplan try and puts the old address back.
func TestNetplanApplyMovesTheManagementPlaneWithTheAddress(t *testing.T) {
	restoreEnvAfterRun(t)
	root, logPath := netplanTryFixture(t) // probe-mgmt staging holds 192.0.2.10
	testHostFirewall = func(string, []string) (int, string) { return 0, "" }
	t.Cleanup(func() { testHostFirewall = nil })
	if code := run([]string{"runtime-set", "SWG_MGMT_IP=192.0.2.5"}); code != 0 {
		t.Fatalf("seed: code=%d", code)
	}
	markSetupDone(t, root)
	envPath := filepath.Join(root, "etc/amastan/runtime.env")
	var sawEnv string
	var gotArgs []string
	testHostFirewall = func(_ string, args []string) (int, string) {
		b, _ := os.ReadFile(envPath)
		sawEnv, gotArgs = string(b), append([]string{}, args...)
		return 0, ""
	}
	if err := liveNetplanApply("/etc/netplan/99-amastan.yaml"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(sawEnv, "SWG_MGMT_IP='192.0.2.10'") {
		t.Fatalf("firewall must be rendered from the address being applied; runtime.env then: %q", sawEnv)
	}
	if !containsArg(gotArgs, "--keep-mgmt-open") {
		t.Fatalf("netplan-apply over the gate must pass --keep-mgmt-open: %q", gotArgs)
	}
	b, _ := os.ReadFile(envPath)
	if !strings.Contains(string(b), "SWG_MGMT_IP='192.0.2.10'") {
		t.Fatalf("runtime.env must keep the applied management address: %q", b)
	}
	if lb, _ := os.ReadFile(logPath); !strings.Contains(string(lb), "confirmed") {
		t.Fatalf("netplan try not confirmed: %s", lb)
	}
}

func TestNetplanApplyRefusedWhenItWouldCloseManagement(t *testing.T) {
	restoreEnvAfterRun(t)
	root, logPath := netplanTryFixture(t)
	testHostFirewall = func(string, []string) (int, string) { return 0, "" }
	t.Cleanup(func() { testHostFirewall = nil })
	if code := run([]string{"runtime-set", "SWG_MGMT_IP=192.0.2.5"}); code != 0 {
		t.Fatalf("seed: code=%d", code)
	}
	markSetupDone(t, root)
	envPath := filepath.Join(root, "etc/amastan/runtime.env")
	before, _ := os.ReadFile(envPath)
	testHostFirewall = func(string, []string) (int, string) {
		return 4, "REFUSED: management plane would close: management address 192.0.2.10 is on no interface"
	}
	err := liveNetplanApply("/etc/netplan/99-amastan.yaml")
	if err == nil || !strings.Contains(err.Error(), "management plane") {
		t.Fatalf("want a refusal naming the management plane, got %v", err)
	}
	if lb, _ := os.ReadFile(logPath); !strings.Contains(string(lb), "rejected") || strings.Contains(string(lb), "confirmed") {
		t.Fatalf("netplan try must be rejected: %s", lb)
	}
	after, _ := os.ReadFile(envPath)
	if string(after) != string(before) {
		t.Fatalf("runtime.env not restored:\nbefore %q\nafter  %q", before, after)
	}
}
