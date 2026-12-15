package setup

import (
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/plan"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

func fullapplyFixture(t *testing.T) (Draft, string, string) {
	t.Helper()
	dir := t.TempDir()
	marker := filepath.Join(dir, "disposable-vm-test")
	_ = os.WriteFile(marker, []byte("1\n"), 0o644)
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	repo, dotenv := applyProductRepoRoot(t)
	stackenv.InstallFakeReleaseEnvForTest(t)
	t.Setenv("AMASTAN_INSTALL_ROOT", repo)
	t.Setenv("AMASTAN_DOTENV_FORCE", dotenv)
	t.Setenv("AMASTAN_RUNTIME_ENV_FORCE", filepath.Join(dir, "runtime.env"))
	t.Setenv("AMASTAN_SETUP_DONE", filepath.Join(dir, "setup.done"))
	t.Setenv("AMASTAN_CONSOLE_PASSWORD_STAGING", filepath.Join(dir, "console-password.staging"))
	t.Setenv("AMASTAN_CONSOLE_PASSWORD_HASH", filepath.Join(dir, "console-password.argon2"))
	t.Setenv("AMASTAN_SETUP_ADMIN_PASSWORD", "CorrectHorseBattery1")
	t.Setenv("AMASTAN_APPLY_STATEDIR", filepath.Join(dir, "apply-state"))
	stateRoot := filepath.Join(dir, "disk-state")
	t.Setenv("AMASTAN_DISK_ENCRYPT_ROOT", stateRoot)
	st := diskencrypt.State{
		SetupDone: true,
		Steps: map[string]diskencrypt.StepRecord{
			diskencrypt.StepFinalize: {CompletedAt: time.Now().UTC()},
		},
	}
	if err := diskencrypt.SaveState(stateRoot, st); err != nil {
		t.Fatal(err)
	}
	d := GoldenDraft(GoldenHardware())
	d.Storage.DiskEncAck = true
	// Production staging pins by MAC; fixture drafts carry explicit MACs.
	d.Network.MgmtMAC = "52:54:00:11:22:33"
	d.Network.DataMAC = "52:54:00:44:55:66"
	sys := filepath.Join(dir, "sys", "class", "net")
	for nic, mac := range map[string]string{"ens3": d.Network.MgmtMAC, "ens4": d.Network.DataMAC} {
		if err := os.MkdirAll(filepath.Join(sys, nic), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sys, nic, "address"), []byte(mac+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	plan.SetNetplanSysfsRootForTest(sys)
	t.Cleanup(plan.ResetNetplanSysfsRootForTest)
	return d, dir, dotenv
}

func TestFullApplyFakeRunnerWritesEnv(t *testing.T) {
	d, dir, envPath := fullapplyFixture(t)
	runner := &plan.FakeRunner{}
	res, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: runner, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Verbs) == 0 {
		t.Fatal("expected verbs")
	}
	b, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	body := string(b)
	if strings.Contains(body, "CorrectHorseBattery1") {
		t.Fatal("cleartext password on disk")
	}
	if !strings.Contains(body, "ADMIN_PASSWORD_HASH='$2") {
		t.Fatal(body)
	}
	if strings.Contains(body, "ADMIN_DEV_PASSWORD") {
		t.Fatal("generated .env must not contain ADMIN_DEV_PASSWORD")
	}
	if _, err := os.Stat(filepath.Join(dir, "setup.done")); err != nil {
		t.Fatal("setup.done should exist after success")
	}
}

func TestFullApplyFailsWithoutAdminPassword(t *testing.T) {
	d, _, _ := fullapplyFixture(t)
	_ = os.Unsetenv("AMASTAN_SETUP_ADMIN_PASSWORD")
	d.Accounts.AdminPassword = ""
	_, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: &plan.FakeRunner{}, FakeRecord: true})
	if err == nil || !strings.Contains(err.Error(), "admin password") {
		t.Fatal(err)
	}
	if _, err := os.Stat(stackenvSetupDone()); !os.IsNotExist(err) {
		t.Fatal("setup.done must not exist on failure")
	}
}

func stackenvSetupDone() string {
	if p := os.Getenv("AMASTAN_SETUP_DONE"); p != "" {
		return p
	}
	return "/etc/amastan/setup.done"
}

// W1-D (F-004): the host firewall loads right after the network step, once runtime.env holds
// both plane addresses, and before the console password and setup.done.
func TestFullApplyAppliesHostFirewallAfterNetwork(t *testing.T) {
	d, _, _ := fullapplyFixture(t)
	runner := &plan.FakeRunner{}
	if _, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: runner, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"}); err != nil {
		t.Fatal(err)
	}
	idx := map[string]int{}
	fw, count := -1, 0
	for i, c := range runner.Calls {
		switch {
		case c.Verb == "host-firewall-apply":
			fw, count = i, count+1
			if len(c.Args) != 0 {
				t.Fatalf("host-firewall-apply args %q", c.Args)
			}
		case c.Verb == "netplan-apply":
			idx["netplan-apply"] = i
		case c.Verb == "runtime-set" && len(c.Args) == 1 && strings.HasPrefix(c.Args[0], "SWG_MGMT_IP="):
			idx["SWG_MGMT_IP"] = i
		case c.Verb == "runtime-set" && len(c.Args) == 1 && strings.HasPrefix(c.Args[0], "SWG_DATA_IP="):
			idx["SWG_DATA_IP"] = i
		case c.Verb == "console-password-install":
			idx["console-password-install"] = i
		}
	}
	if count != 1 {
		t.Fatalf("host-firewall-apply called %d times: %+v", count, runner.Calls)
	}
	for _, before := range []string{"netplan-apply", "SWG_MGMT_IP", "SWG_DATA_IP"} {
		i, ok := idx[before]
		if !ok || i > fw {
			t.Fatalf("%s (at %d, seen=%v) must come before host-firewall-apply (at %d)", before, i, ok, fw)
		}
	}
	if i, ok := idx["console-password-install"]; !ok || i < fw {
		t.Fatalf("host-firewall-apply (at %d) must come before console-password-install (at %d)", fw, i)
	}
}

func TestFullApplyStopsWhenHostFirewallFails(t *testing.T) {
	d, _, _ := fullapplyFixture(t)
	runner := &plan.FakeRunner{FailAtVerb: "host-firewall-apply"}
	_, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: runner, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"})
	if err == nil || !strings.Contains(err.Error(), "step firewall") {
		t.Fatalf("want step firewall error, got %v", err)
	}
	for _, c := range runner.Calls {
		if c.Verb == "console-password-install" || c.Verb == "setup-finish" {
			t.Fatalf("%s ran after a failed firewall step", c.Verb)
		}
	}
	if _, err := os.Stat(stackenvSetupDone()); !os.IsNotExist(err) {
		t.Fatal("setup.done must not exist after a failed firewall step")
	}
}

// CTO ruling Q4: GRUB's password_pbkdf2 format, checked against an independent PBKDF2
// (Python hashlib.pbkdf2_hmac("sha512", b"fixture-not-a-secret", bytes(range(64)), 10000, 64)).
func TestGrubPBKDF2MatchesIndependentVector(t *testing.T) {
	salt := make([]byte, 64)
	for i := range salt {
		salt[i] = byte(i)
	}
	got := grubPBKDF2WithSalt("fixture-not-a-secret", salt, 10000)
	want := "grub.pbkdf2.sha512.10000." + strings.ToUpper("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f") +
		".B0B276429AF3AA88A43212F7E590D05C740B2BA048A6FE34C23EA55D8832E1C0C1BEC651D80E0D34AAB97A70A7477618EBE351E3CE181132451A0A53474EB1CA"
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	a, err := GrubPBKDF2("x")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := GrubPBKDF2("x")
	if a == b {
		t.Fatal("salt must be random per hash")
	}
	if _, err := GrubPBKDF2(""); err == nil {
		t.Fatal("empty password must be refused")
	}
}

// CTO ruling Q4: Setup sets the boot-menu password from the console password; only the hash
// leaves the process, after console-password-install and before setup.done.
func TestFullApplySetsBootMenuPasswordFromConsolePassword(t *testing.T) {
	d, dir, _ := fullapplyFixture(t)
	consolePW := d.Accounts.ConsolePassword
	// Design A is opt-in only (CTO ruling after fix round 3): the image setting turns it on.
	policy := filepath.Join(dir, "boot-menu-password")
	if err := os.WriteFile(policy, []byte(BootMenuPasswordFromConsole+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AMASTAN_BOOT_MENU_PASSWORD_POLICY", policy)
	hashPath := filepath.Join(dir, "grub-password.pbkdf2")
	t.Setenv("AMASTAN_GRUB_PASSWORD_HASH", hashPath)
	runner := &plan.FakeRunner{}
	if _, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: runner, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"}); err != nil {
		t.Fatal(err)
	}
	console, grub := -1, -1
	for i, c := range runner.Calls {
		switch c.Verb {
		case "console-password-install":
			console = i
		case "grub-password-install":
			grub = i
			if len(c.Args) != 1 || c.Args[0] != "/run/amastan/grub-password.staging" {
				t.Fatalf("grub-password-install args %q", c.Args)
			}
		}
	}
	if grub < 0 || grub < console {
		t.Fatalf("grub-password-install at %d must follow console-password-install at %d", grub, console)
	}
	fi, err := os.Stat(hashPath)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("hash file: %v %v", fi, err)
	}
	b, _ := os.ReadFile(hashPath)
	hash := strings.TrimSpace(string(b))
	if strings.Contains(hash, consolePW) {
		t.Fatal("cleartext console password in the boot-menu hash file")
	}
	parts := strings.Split(hash, ".")
	if len(parts) != 6 || strings.Join(parts[:3], ".") != "grub.pbkdf2.sha512" {
		t.Fatalf("not a GRUB PBKDF2 hash: %q", hash)
	}
	rounds, err := strconv.Atoi(parts[3])
	if err != nil {
		t.Fatal(err)
	}
	salt, err := hex.DecodeString(parts[4])
	if err != nil {
		t.Fatal(err)
	}
	if grubPBKDF2WithSalt(consolePW, salt, rounds) != hash {
		t.Fatal("boot-menu hash does not verify against the console password")
	}
	if grubPBKDF2WithSalt(consolePW+"x", salt, rounds) == hash {
		t.Fatal("wrong password verified")
	}
}

// W1-D review P2-4: the boot-menu hash uses a work factor far above GRUB's 10 000 default.
func TestGrubPBKDF2UsesTheRaisedWorkFactor(t *testing.T) {
	h, err := GrubPBKDF2("x")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "grub.pbkdf2.sha512.2000000.") {
		t.Fatalf("rounds: %s", h[:40])
	}
}

// W1-D review P2-3: a plane still waiting at the firewall step does not fail Setup; Setup's
// output says which plane waits.
func TestFullApplyReportsAWaitingPlane(t *testing.T) {
	d, dir, _ := fullapplyFixture(t)
	state := filepath.Join(dir, "host-firewall.state")
	if err := os.WriteFile(state, []byte("mode=planes\nrender4=x\nwaiting=data data address 192.0.2.11 is on no interface (not configured yet, or its NIC has no link)\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AMASTAN_HOST_FIREWALL_STATE", state)
	res, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: &plan.FakeRunner{}, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.StackDetail, "data plane") || !strings.Contains(res.StackDetail, "waiting") || !strings.Contains(res.StackDetail, "192.0.2.11") {
		t.Fatalf("StackDetail does not name the waiting plane: %q", res.StackDetail)
	}
}

func TestFullApplySaysNothingWhenBothPlanesAreOpen(t *testing.T) {
	d, dir, _ := fullapplyFixture(t)
	state := filepath.Join(dir, "host-firewall.state")
	if err := os.WriteFile(state, []byte("mode=planes\nrender4=x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AMASTAN_HOST_FIREWALL_STATE", state)
	res, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: &plan.FakeRunner{}, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.StackDetail, "waiting") {
		t.Fatalf("no plane waits: %q", res.StackDetail)
	}
}

// CTO ruling after fix round 3 (Q4): the default is design B. The image ships a random
// boot-menu hash nobody holds and Setup leaves it: no grub-password-install, and no hash
// derived from the console password is written anywhere, nor the password itself.
func TestFullApplyDefaultLeavesTheBootMenuHashAlone(t *testing.T) {
	d, dir, _ := fullapplyFixture(t)
	consolePW := d.Accounts.ConsolePassword
	hashPath := filepath.Join(dir, "grub-password.pbkdf2")
	t.Setenv("AMASTAN_GRUB_PASSWORD_HASH", hashPath)
	t.Setenv("AMASTAN_BOOT_MENU_PASSWORD_POLICY", filepath.Join(dir, "no-such-policy"))
	runner := &plan.FakeRunner{}
	if _, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: runner, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"}); err != nil {
		t.Fatal(err)
	}
	for _, c := range runner.Calls {
		if c.Verb == "grub-password-install" {
			t.Fatalf("default Setup must not touch the boot-menu password: %+v", c)
		}
		for _, a := range c.Args {
			if strings.Contains(a, consolePW) || strings.Contains(a, "grub.pbkdf2") {
				t.Fatalf("verb %s carries the console password or a boot-menu hash in its arguments", c.Verb)
			}
		}
	}
	if _, err := os.Stat(hashPath); !os.IsNotExist(err) {
		t.Fatal("a boot-menu hash was written")
	}
	// Nothing Setup wrote (runtime.env, .env, staging, audit, the console argon2 file) holds the
	// console password or a GRUB PBKDF2 hash. The console's own argon2id hash is the pre-existing
	// console lock (/etc/amastan/console-password.argon2) and is allowed.
	_ = filepath.WalkDir(dir, func(p string, e os.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return nil
		}
		b, _ := os.ReadFile(p)
		if strings.Contains(string(b), consolePW) {
			t.Errorf("%s holds the console password", p)
		}
		if strings.Contains(string(b), "grub.pbkdf2") {
			t.Errorf("%s holds a GRUB PBKDF2 hash", p)
		}
		return nil
	})
}

func TestBootMenuPolicyOnlyAcceptsTheExactValue(t *testing.T) {
	dir := t.TempDir()
	fullapplyFixture(t)
	p := filepath.Join(dir, "policy")
	t.Setenv("AMASTAN_BOOT_MENU_PASSWORD_POLICY", p)
	for body, want := range map[string]bool{"console\n": true, "console": true, "": false, "random\n": false, "Console\n": false, "console-ish\n": false} {
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := bootMenuPasswordFromConsole(); got != want {
			t.Fatalf("policy %q: got %v want %v", body, got, want)
		}
	}
}

// W1-D re-review NR-2: a proof build (known boot-menu hash supplied at build) is visible to the
// admin at the end of Setup; a release image says nothing.
func TestFullApplyMarksAProofBuild(t *testing.T) {
	d, dir, _ := fullapplyFixture(t)
	marker := filepath.Join(dir, "proof-build")
	t.Setenv("AMASTAN_PROOF_BUILD_MARKER", marker)
	res, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: &plan.FakeRunner{}, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.StackDetail, "PROOF BUILD") {
		t.Fatalf("release image must not say PROOF BUILD: %q", res.StackDetail)
	}
	if err := os.WriteFile(marker, []byte("proof build\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	d2, _, _ := fullapplyFixture(t)
	t.Setenv("AMASTAN_PROOF_BUILD_MARKER", marker)
	res, err = FullApply(d2, plan.Current{}, ApplyConfig{Runner: &plan.FakeRunner{}, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.StackDetail, "PROOF BUILD") || !strings.Contains(res.StackDetail, "not for customers") {
		t.Fatalf("proof build not shown in the Setup summary: %q", res.StackDetail)
	}
}
