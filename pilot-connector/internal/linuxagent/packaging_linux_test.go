//go:build linux

package linuxagent

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

// W7-LINUX L1 items 1 and 8: the systemd unit and the .deb skeleton (packaging/linux at the repo
// root). The maintainer scripts run here with DPKG_ROOT (dpkg's own prefix for chrootless
// maintainer scripts) and stand-ins for deb-systemd-helper, deb-systemd-invoke, systemctl and the
// agent binary, so no test touches the host's systemd or /var/lib.

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, _ := runtime.Caller(0)
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", ".."))
}

func pkgFile(t *testing.T, name string) string {
	t.Helper()
	p := filepath.Join(repoRoot(t), "packaging", "linux", name)
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("missing %s: %v", p, err)
	}
	return p
}

// unitKeys parses a unit file into section -> key -> values (keys may repeat).
func unitKeys(t *testing.T, path string) map[string]map[string][]string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := map[string]map[string][]string{}
	sec := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			sec = strings.Trim(line, "[]")
			out[sec] = map[string][]string{}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("%s: bad line %q", path, line)
		}
		out[sec][k] = append(out[sec][k], v)
	}
	return out
}

func one(t *testing.T, u map[string]map[string][]string, sec, key, want string) {
	t.Helper()
	got := u[sec][key]
	if len(got) != 1 || got[0] != want {
		t.Errorf("[%s] %s=%v, want exactly %q", sec, key, got, want)
	}
}

func TestUnitRunsAsRootRestartsWithBackoffAndIsHardened(t *testing.T) {
	path := pkgFile(t, "amastan-agent.service")
	u := unitKeys(t, path)
	one(t, u, "Service", "ExecStart", "/usr/bin/amastan-agent run")
	one(t, u, "Service", "User", "root")
	one(t, u, "Service", "Environment", "PILOT_STATE_DIR=/var/lib/amastan-agent")
	// Windows parity: sc.exe failure actions restart/5000/restart/5000/restart/60000.
	one(t, u, "Service", "Restart", "on-failure")
	one(t, u, "Service", "RestartSec", "5s")
	one(t, u, "Service", "RestartSteps", "2")
	one(t, u, "Service", "RestartMaxDelaySec", "60s")
	one(t, u, "Unit", "StartLimitIntervalSec", "0")
	// State and socket: the only places the core agent writes.
	one(t, u, "Service", "StateDirectory", "amastan-agent")
	one(t, u, "Service", "StateDirectoryMode", "0700")
	one(t, u, "Service", "RuntimeDirectory", "amastan-agent")
	one(t, u, "Service", "RuntimeDirectoryMode", "0755")
	one(t, u, "Service", "UMask", "0077")
	one(t, u, "Service", "NoNewPrivileges", "yes")
	one(t, u, "Service", "ProtectSystem", "strict")
	one(t, u, "Service", "ProtectHome", "read-only")
	one(t, u, "Service", "PrivateTmp", "yes")
	// L2's nftables table needs CAP_NET_ADMIN; nothing else (L3's trust-store writes are root
	// writing root's files; NSS is done in the user's session).
	one(t, u, "Service", "CapabilityBoundingSet", "CAP_NET_ADMIN")
	one(t, u, "Service", "RestrictAddressFamilies", "AF_UNIX AF_INET AF_INET6 AF_NETLINK")
	// Beyond its StateDirectory and RuntimeDirectory: the network area (L2) replaces
	// /etc/environment by a rename and creates browser policy folders, so /etc itself must be
	// writable, plus the Chromium snap's policy folder; the trust area (L3) adds CA files under
	// /usr/local/share/ca-certificates. Nothing else under /usr, and not /home.
	rw := strings.Join(u["Service"]["ReadWritePaths"], " ")
	if rw != "/etc -/var/snap/chromium -/usr/local/share/ca-certificates" {
		t.Errorf("ReadWritePaths=%q", rw)
	}
	// PrivateDevices, DeviceAllow and ProtectClock (it implies DeviceAllow=char-rtc r, which closes
	// every other device) would hide the TPM2 systemd-creds seals the token to.
	for _, key := range []string{"PrivateDevices", "DeviceAllow", "DevicePolicy", "ProtectClock"} {
		if v := u["Service"][key]; len(v) != 0 {
			t.Errorf("%s=%v would hide /dev/tpmrm0 from the service", key, v)
		}
	}
	one(t, u, "Install", "WantedBy", "multi-user.target")
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "0.0.0.0") || regexp.MustCompile(`192\.168\.12[23]\.`).Match(raw) {
		t.Error("the unit names a wildcard bind or a lab address")
	}
}

// systemd itself parses the unit (only the ExecStart path is pointed at a stand-in, since the
// binary is not installed here).
func TestUnitPassesSystemdAnalyzeVerify(t *testing.T) {
	sa, err := exec.LookPath("systemd-analyze")
	if err != nil {
		t.Skip("systemd-analyze not on this host")
	}
	dir := t.TempDir()
	stub := filepath.Join(dir, "amastan-agent")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(pkgFile(t, "amastan-agent.service"))
	unit := strings.Replace(string(raw), "ExecStart=/usr/bin/amastan-agent run", "ExecStart="+stub+" run", 1)
	path := filepath.Join(dir, "amastan-agent.service")
	if err := os.WriteFile(path, []byte(unit), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(sa, "verify", "--man=no", path).CombinedOutput()
	if err != nil || strings.Contains(string(out), "amastan-agent.service:") {
		t.Fatalf("systemd-analyze verify: %v\n%s", err, out)
	}
}

// scriptRig: a fake root for DPKG_ROOT and stand-ins that log every call.
type scriptRig struct {
	root, bin, log string
}

func newScriptRig(t *testing.T, systemdBooted bool) *scriptRig {
	t.Helper()
	g := &scriptRig{root: t.TempDir(), bin: t.TempDir()}
	g.log = filepath.Join(t.TempDir(), "calls.log")
	stub := "#!/bin/sh\necho \"$(basename \"$0\") $*\" >> " + g.log + "\nexit 0\n"
	// loginctl: no session (L7's postinst asks it who is at the screen; never the host's logind).
	for _, name := range []string{"deb-systemd-helper", "deb-systemd-invoke", "systemctl", "loginctl"} {
		if err := os.WriteFile(filepath.Join(g.bin, name), []byte(stub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	agent := filepath.Join(g.root, "usr", "bin", "amastan-agent")
	if err := os.MkdirAll(filepath.Dir(agent), 0o755); err != nil {
		t.Fatal(err)
	}
	// The agent stand-in fails, as an uninstall that could not remove something does (exit 1).
	agentStub := "#!/bin/sh\necho \"amastan-agent $* PILOT_STATE_DIR=$PILOT_STATE_DIR\" >> " + g.log + "\necho 'Removed:'\nexit 1\n"
	if err := os.WriteFile(agent, []byte(agentStub), 0o755); err != nil {
		t.Fatal(err)
	}
	if systemdBooted {
		if err := os.MkdirAll(filepath.Join(g.root, "run", "systemd", "system"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return g
}

func (g *scriptRig) run(t *testing.T, script string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command("/bin/sh", append([]string{pkgFile(t, filepath.Join("debian", script))}, args...)...)
	cmd.Env = []string{"DPKG_ROOT=" + g.root, "PATH=" + g.bin + ":/usr/bin:/bin", "TMPDIR=" + os.TempDir()}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func (g *scriptRig) calls(t *testing.T) []string {
	t.Helper()
	raw, err := os.ReadFile(g.log)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(raw)), "\n")
}

func indexOf(calls []string, prefix string) int {
	for i, c := range calls {
		if strings.HasPrefix(c, prefix) {
			return i
		}
	}
	return -1
}

func TestPostinstCreatesTheStateDirEnablesAndStartsTheUnit(t *testing.T) {
	g := newScriptRig(t, true)
	out, err := g.run(t, "postinst", "configure")
	if err != nil {
		t.Fatalf("postinst: %v\n%s", err, out)
	}
	fi, err := os.Stat(filepath.Join(g.root, "var", "lib", "amastan-agent"))
	if err != nil || !fi.IsDir() || fi.Mode().Perm() != 0o700 {
		t.Fatalf("state dir %v %v, want a 0700 directory", fi, err)
	}
	calls := g.calls(t)
	for _, want := range []string{"deb-systemd-helper enable amastan-agent.service", "systemctl --system daemon-reload", "deb-systemd-invoke start amastan-agent.service"} {
		if indexOf(calls, want) < 0 {
			t.Errorf("postinst did not run %q: %v", want, calls)
		}
	}
	if indexOf(calls, "amastan-agent") >= 0 {
		t.Errorf("postinst must not run the agent (no enrolment from the package): %v", calls)
	}
	if !strings.Contains(out, "amastan-agent enroll --server http://") || !strings.Contains(out, "--code-file") {
		t.Errorf("postinst must say how to enrol:\n%s", out)
	}
}

func TestPostinstOnUpgradeRestarts(t *testing.T) {
	g := newScriptRig(t, true)
	if out, err := g.run(t, "postinst", "configure", "1.1.0"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if indexOf(g.calls(t), "deb-systemd-invoke restart amastan-agent.service") < 0 {
		t.Errorf("an upgrade restarts the unit: %v", g.calls(t))
	}
}

func TestPostinstWithoutSystemdRunningOnlyEnables(t *testing.T) {
	g := newScriptRig(t, false)
	if out, err := g.run(t, "postinst", "configure"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	calls := g.calls(t)
	if indexOf(calls, "deb-systemd-helper enable") < 0 || indexOf(calls, "deb-systemd-invoke") >= 0 || indexOf(calls, "systemctl") >= 0 {
		t.Errorf("no running systemd (chroot, image build): enable only, got %v", calls)
	}
}

func TestPrermRemoveStopsTheUnitThenUndoesWhatTheAgentAdded(t *testing.T) {
	g := newScriptRig(t, true)
	out, err := g.run(t, "prerm", "remove")
	if err != nil {
		t.Fatalf("an uninstall that reports leftovers must not block the removal: %v\n%s", err, out)
	}
	calls := g.calls(t)
	stop := indexOf(calls, "deb-systemd-invoke stop amastan-agent.service")
	undo := indexOf(calls, "amastan-agent uninstall")
	if stop < 0 || undo < 0 || stop > undo {
		t.Fatalf("stop the unit first (no drift repair during the undo), then uninstall: %v", calls)
	}
	if !strings.Contains(calls[undo], "PILOT_STATE_DIR="+filepath.Join(g.root, "var", "lib", "amastan-agent")) {
		t.Errorf("uninstall must read the manifest under DPKG_ROOT: %s", calls[undo])
	}
	if !strings.Contains(out, "Removed:") {
		t.Errorf("the uninstall lists must reach the apt output:\n%s", out)
	}
}

func TestPrermUpgradeUndoesNothing(t *testing.T) {
	g := newScriptRig(t, true)
	if out, err := g.run(t, "prerm", "upgrade", "1.2.0"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if indexOf(g.calls(t), "amastan-agent") >= 0 || indexOf(g.calls(t), "deb-systemd-invoke stop") >= 0 {
		t.Errorf("an upgrade keeps everything: %v", g.calls(t))
	}
}

func TestPostrmRemoveKeepsTheState(t *testing.T) {
	g := newScriptRig(t, true)
	state := filepath.Join(g.root, "var", "lib", "amastan-agent")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	if out, err := g.run(t, "postrm", "remove"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, err := os.Stat(state); err != nil {
		t.Fatal("apt remove must keep the enrolment state")
	}
	if indexOf(g.calls(t), "deb-systemd-helper mask amastan-agent.service") < 0 {
		t.Errorf("calls %v", g.calls(t))
	}
}

func TestPostrmPurgeRemovesExactlyTheAgentsDirsAndListsWhatTheManifestStillHolds(t *testing.T) {
	g := newScriptRig(t, true)
	state := filepath.Join(g.root, "var", "lib", "amastan-agent")
	manifest := filepath.Join(state, "install-manifest")
	if err := os.MkdirAll(manifest, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(state, "state.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	left := `{"v":1,"owner":"trust","kind":"file","path":"/usr/local/share/ca-certificates/amastan-interception-ca.crt","sha256":"00"}` + "\n"
	if err := os.WriteFile(filepath.Join(manifest, "trust.jsonl"), []byte(left), 0o600); err != nil {
		t.Fatal(err)
	}
	etc := filepath.Join(g.root, "etc", "amastan-agent")
	if err := os.MkdirAll(etc, 0o755); err != nil {
		t.Fatal(err)
	}
	foreign := []string{filepath.Join(g.root, "etc", "environment"), filepath.Join(g.root, "var", "lib", "other", "x")}
	for _, f := range foreign {
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte("keep"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out, err := g.run(t, "postrm", "purge")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, gone := range []string{state, etc} {
		if _, err := os.Lstat(gone); !os.IsNotExist(err) {
			t.Errorf("%s survived the purge", gone)
		}
	}
	for _, f := range foreign {
		if _, err := os.Stat(f); err != nil {
			t.Errorf("purge removed %s, which is not the agent's", f)
		}
	}
	removed := strings.Index(out, "Removed:\n")
	leftAt := strings.Index(out, "Left on this PC:\n")
	if removed < 0 || leftAt < removed {
		t.Fatalf("purge output:\n%s", out)
	}
	if !strings.Contains(out[removed:leftAt], "/var/lib/amastan-agent (enrolment state and device token)") {
		t.Errorf("Removed must name the state:\n%s", out)
	}
	if !strings.Contains(out[leftAt:], "/usr/local/share/ca-certificates/amastan-interception-ca.crt") {
		t.Errorf("Left must name what the manifest still holds:\n%s", out)
	}
	calls := g.calls(t)
	if indexOf(calls, "deb-systemd-helper purge amastan-agent.service") < 0 {
		t.Errorf("calls %v", calls)
	}
}

// When the last uninstall could not remove everything (an area kept its ledger for a retry, L3),
// purge keeps the state directory and says so.
func TestPostrmPurgeKeepsTheStateWhenTheUninstallWasIncomplete(t *testing.T) {
	g := newScriptRig(t, true)
	state := filepath.Join(g.root, "var", "lib", "amastan-agent")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"uninstall-incomplete", "trust-manifest.json"} {
		if err := os.WriteFile(filepath.Join(state, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, err := g.run(t, "postrm", "purge")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, err := os.Stat(filepath.Join(state, "trust-manifest.json")); err != nil {
		t.Fatal("purge deleted the ledger of what the uninstall could not remove")
	}
	leftAt := strings.Index(out, "Left on this PC:\n")
	if leftAt < 0 || !strings.Contains(out[leftAt:], "/var/lib/amastan-agent (kept: the uninstall could not remove everything") {
		t.Fatalf("purge output:\n%s", out)
	}
}

// Round 3 (core review P3): purge removes the agent's own directories only. A symlinked
// /var/lib/amastan-agent or /etc/amastan-agent is not the agent's directory: it is neither
// removed, nor followed (no manifest read through it), nor listed as removed; it is listed under
// "Left" for the administrator.
func TestPostrmPurgeRefusesASymlinkedStateOrEtcDir(t *testing.T) {
	g := newScriptRig(t, true)
	victims := map[string]string{
		filepath.Join(g.root, "var", "lib", "amastan-agent"): filepath.Join(g.root, "srv", "state-elsewhere"),
		filepath.Join(g.root, "etc", "amastan-agent"):        filepath.Join(g.root, "srv", "etc-elsewhere"),
	}
	for link, target := range victims {
		if err := os.MkdirAll(filepath.Join(target, "install-manifest"), 0o700); err != nil {
			t.Fatal(err)
		}
		row := `{"v":1,"owner":"trust","kind":"file","path":"/followed/through/the/link","sha256":"00"}` + "\n"
		if err := os.WriteFile(filepath.Join(target, "install-manifest", "trust.jsonl"), []byte(row), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(target, "keep"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	out, err := g.run(t, "postrm", "purge")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for link, target := range victims {
		if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
			t.Errorf("%s: the symlink was removed or replaced (%v); purge must leave it for the administrator", link, err)
		}
		if _, err := os.Stat(filepath.Join(target, "keep")); err != nil {
			t.Errorf("purge removed a file through the symlink %s: %v", link, err)
		}
	}
	removed := strings.Index(out, "Removed:\n")
	leftAt := strings.Index(out, "Left on this PC:\n")
	if removed < 0 || leftAt < removed {
		t.Fatalf("purge output:\n%s", out)
	}
	for _, name := range []string{"/var/lib/amastan-agent", "/etc/amastan-agent"} {
		if strings.Contains(out[removed:leftAt], name) {
			t.Errorf("Removed names %s, which was a symlink and was not removed:\n%s", name, out)
		}
		if !strings.Contains(out[leftAt:], name) || !strings.Contains(out[leftAt:], "symbolic link") {
			t.Errorf("Left must name %s as a symbolic link that was kept:\n%s", name, out)
		}
	}
	if strings.Contains(out, "/followed/through/the/link") {
		t.Errorf("purge read an install manifest through the symlink:\n%s", out)
	}
}

func TestPostrmPurgeWithAnEmptyManifestLeavesNothing(t *testing.T) {
	g := newScriptRig(t, true)
	if err := os.MkdirAll(filepath.Join(g.root, "var", "lib", "amastan-agent"), 0o700); err != nil {
		t.Fatal(err)
	}
	out, err := g.run(t, "postrm", "purge")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !strings.Contains(out, "Left on this PC:\n  (nothing)") {
		t.Errorf("purge output:\n%s", out)
	}
}

func buildDeb(t *testing.T, bundle string) (string, string, error) {
	t.Helper()
	if _, err := exec.LookPath("dpkg-deb"); err != nil {
		t.Skip("dpkg-deb not on this host")
	}
	bin := filepath.Join(t.TempDir(), "amastan-agent")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	out := t.TempDir()
	args := []string{pkgFile(t, "build-deb.sh"), "--binary", bin, "--version", "1.1.0", "--out", out}
	if bundle != "" {
		args = append(args, "--bundle", bundle)
	}
	cmd := exec.Command("/bin/sh", args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "TMPDIR=" + os.TempDir()}
	raw, err := cmd.CombinedOutput()
	return filepath.Join(out, "amastan-agent_1.1.0_amd64.deb"), string(raw), err
}

func debContents(t *testing.T, deb string) string {
	t.Helper()
	raw, err := exec.Command("dpkg-deb", "-c", deb).CombinedOutput()
	if err != nil {
		t.Fatalf("dpkg-deb -c: %v\n%s", err, raw)
	}
	return string(raw)
}

// noWritableEntries: no file or directory of the package is writable by group or others,
// whatever the builder's umask (a 002 umask made ./usr/ and ./usr/lib/ 0775).
func noWritableEntries(t *testing.T, listing string) {
	t.Helper()
	for _, line := range strings.Split(strings.TrimSpace(listing), "\n") {
		if len(line) < 10 || line[0] == 'l' {
			continue // a symlink's mode bits mean nothing (L4: the user unit's wants link)
		}
		if line[5] == 'w' || line[8] == 'w' {
			t.Errorf("writable by group or others in the package: %s", line)
		}
	}
}

func TestBuildDebGenericPackage(t *testing.T) {
	deb, out, err := buildDeb(t, "")
	if err != nil {
		t.Fatalf("build-deb.sh: %v\n%s", err, out)
	}
	c := debContents(t, deb)
	for _, want := range []*regexp.Regexp{
		regexp.MustCompile(`-rwxr-xr-x root/root .* \./usr/bin/amastan-agent\n`),
		regexp.MustCompile(`-rw-r--r-- root/root .* \./usr/lib/systemd/system/amastan-agent\.service\n`),
	} {
		if !want.MatchString(c) {
			t.Errorf("package lacks %s:\n%s", want, c)
		}
	}
	if strings.Contains(c, "bundle") {
		t.Errorf("the generic package carries no pin:\n%s", c)
	}
	noWritableEntries(t, c)
	for field, want := range map[string]string{"Package": "amastan-agent", "Version": "1.1.0", "Architecture": "amd64",
		// nft for the network area's table (L2), update-ca-certificates and certutil for the trust
		// area (L3); without dconf a GNOME PC reads as proxy not in place, by design (L2). The
		// session helper (L4) recommends its dialog, notification, open and password tools: without
		// them it says what it cannot do (session:unsupported_<reason>).
		"Depends": "systemd, nftables, ca-certificates, libnss3-tools", "Recommends": "dconf-cli, zenity, libnotify-bin, xdg-utils, pkexec | policykit-1"} {
		got, err := exec.Command("dpkg-deb", "-f", deb, field).Output()
		if err != nil || strings.TrimSpace(string(got)) != want {
			t.Errorf("%s=%q (%v), want %q", field, got, err, want)
		}
	}
	ctrl := t.TempDir()
	if raw, err := exec.Command("dpkg-deb", "-e", deb, ctrl).CombinedOutput(); err != nil {
		t.Fatalf("dpkg-deb -e: %v\n%s", err, raw)
	}
	for _, s := range []string{"postinst", "prerm", "postrm"} {
		fi, err := os.Stat(filepath.Join(ctrl, s))
		if err != nil || fi.Mode().Perm() != 0o755 {
			t.Errorf("%s: %v %v, want 0755", s, fi, err)
		}
	}
}

func TestBuildDebPerApplianceCarriesTheWholePin(t *testing.T) {
	bundle := t.TempDir()
	for name, body := range map[string]string{"ca.crt": "ca", "box-public-key.pem": "key", "appliance-address.json": `{"version":1,"data_address":"203.0.113.10"}`} {
		if err := os.WriteFile(filepath.Join(bundle, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	deb, out, err := buildDeb(t, bundle)
	if err != nil {
		t.Fatalf("build-deb.sh: %v\n%s", err, out)
	}
	c := debContents(t, deb)
	for _, name := range []string{"ca.crt", "box-public-key.pem", "appliance-address.json"} {
		re := regexp.MustCompile(`-rw-r--r-- root/root .* \./usr/share/amastan-agent/bundle/` + regexp.QuoteMeta(name) + `\n`)
		if !re.MatchString(c) {
			t.Errorf("package lacks root 0644 bundle/%s:\n%s", name, c)
		}
	}
	if !regexp.MustCompile(`drwxr-xr-x root/root .* \./usr/share/amastan-agent/bundle/\n`).MatchString(c) {
		t.Errorf("bundle dir must be root 0755:\n%s", c)
	}
	noWritableEntries(t, c)

	if err := os.Remove(filepath.Join(bundle, "appliance-address.json")); err != nil {
		t.Fatal(err)
	}
	if _, out, err := buildDeb(t, bundle); err == nil {
		t.Fatalf("a bundle without the appliance address must be refused (the enrol guard needs it):\n%s", out)
	}
}

// Parity row 20 and the project locks: no Linux source or packaging file names a lab address or
// binds the wildcard address. The agent follows the addresses desired state and the bundle give.
func TestLinuxFilesNameNoLabAddressAndNoWildcardBind(t *testing.T) {
	lab := regexp.MustCompile(`192\.168\.12[23]\.\d+|0\.0\.0\.0`)
	root := repoRoot(t)
	var files []string
	_ = filepath.Walk(filepath.Join(root, "pilot-connector"), func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		if strings.HasSuffix(p, "_linux.go") || strings.Contains(rel, "internal/linuxagent/") ||
			strings.Contains(rel, "internal/installmanifest/") || strings.Contains(rel, "cmd/amastan-agent/") {
			files = append(files, p)
		}
		return nil
	})
	_ = filepath.Walk(filepath.Join(root, "packaging", "linux"), func(p string, fi os.FileInfo, err error) error {
		if err == nil && !fi.IsDir() {
			files = append(files, p)
		}
		return nil
	})
	if len(files) < 10 {
		t.Fatalf("scanned only %d files: %v", len(files), files)
	}
	for _, f := range files {
		raw, _ := os.ReadFile(f)
		if m := lab.Find(raw); m != nil {
			t.Errorf("%s names %s", f, m)
		}
	}
}
