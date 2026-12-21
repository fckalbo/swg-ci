//go:build linux

package linuxagent

import (
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// W7-LINUX L7 (parity rows 18, 22, 23, 24): the package as a whole.
//   - remove / purge undo the trust area, then the network area, then the install manifest, then
//     the state (L1 report §3.3: the area undos were left for the merge);
//   - row 22: `apt install` with a preseeded code file enrols with nobody signed in (the server is
//     the data address the pin file names), before the service first starts;
//   - row 23: a double-click install starts the session helper for whoever is at the screen, so
//     the first-run window opens without a new login;
//   - row 24: the package README is the mass-deployment guide (Ansible / Landscape).

func TestUninstallUndoesTrustThenNetworkThenTheManifest(t *testing.T) {
	var names []string
	for _, a := range registeredAreas() {
		names = append(names, a.name)
	}
	if strings.Join(names, ",") != "trust,network" {
		t.Fatalf("area undos %v, want trust then network (then the install manifest, then postrm's state)", names)
	}
}

// --- row 22: preseeded enrolment -------------------------------------------------------------------

// preseedRig: the enrol rig's bundle moved into a preseed folder laid out as the README says
// (/etc/amastan-agent/{enrol-code,bundle/}).
func preseedRig(t *testing.T) (*enrolRig, string) {
	t.Helper()
	g := newEnrolRig(t, "", "")
	pre := filepath.Join(t.TempDir(), "etc-amastan-agent")
	if err := os.Mkdir(pre, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(g.bundleDir, filepath.Join(pre, "bundle")); err != nil {
		t.Fatal(err)
	}
	g.bundleDir = filepath.Join(pre, "bundle")
	if err := os.WriteFile(filepath.Join(pre, PreseedCodeFile), []byte(testCode+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return g, pre
}

func TestPreseedEnrolsOnTheBundlesDataAddressAndSpendsTheCodeFile(t *testing.T) {
	g, pre := preseedRig(t)
	code, out := run(t, "", "enroll", "--preseed", pre)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if !strings.Contains(out, "Enrolled device_id=dev-9") || strings.Contains(out, testCode) {
		t.Fatalf("output:\n%s", out)
	}
	if g.box.count() != 1 || len(g.box.codes) != 1 || g.box.codes[0] != testCode {
		t.Fatalf("appliance saw %d requests, codes %q", g.box.count(), g.box.codes)
	}
	if _, err := os.Lstat(filepath.Join(pre, PreseedCodeFile)); !os.IsNotExist(err) {
		t.Fatalf("the one-time code file stays on disk after a successful enrolment: %v", err)
	}
	// Run again (apt reinstall, a second postinst): no code file, nothing sent, not an error.
	code, out = run(t, "", "enroll", "--preseed", pre)
	if code != 0 || g.box.count() != 1 {
		t.Fatalf("second run: exit %d, %d requests:\n%s", code, g.box.count(), out)
	}
}

// Round 2: the unused one-time code must not stay on disk either; the output says it was removed.
func TestPreseedOnAnEnrolledPCLeavesTheCodeUnspent(t *testing.T) {
	g, pre := preseedRig(t)
	if code, out := run(t, "", "enroll", "--preseed", pre); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if err := os.WriteFile(filepath.Join(pre, PreseedCodeFile), []byte("ANOTHER-code\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out := run(t, "", "enroll", "--preseed", pre)
	if code != 0 || g.box.count() != 1 {
		t.Fatalf("an enrolled PC must not spend another code: exit %d, %d requests:\n%s", code, g.box.count(), out)
	}
	if !strings.Contains(out, "already enrolled") {
		t.Fatalf("say why nothing was done:\n%s", out)
	}
	if _, err := os.Lstat(filepath.Join(pre, PreseedCodeFile)); !os.IsNotExist(err) {
		t.Fatalf("the unused one-time code must be removed from disk (err=%v):\n%s", err, out)
	}
	if !strings.Contains(out, "removed") {
		t.Fatalf("say that the unused code file was removed:\n%s", out)
	}
	if strings.Contains(out, "ANOTHER-code") {
		t.Fatalf("the code must never be printed:\n%s", out)
	}
}

func TestPreseedFailureKeepsTheCodeFileAndNeverPrintsTheCode(t *testing.T) {
	g, pre := preseedRig(t)
	g.box.answerWith(httpRefusal(testCode))
	code, out := run(t, "", "enroll", "--preseed", pre)
	if code == 0 || strings.Contains(out, testCode) {
		t.Fatalf("exit %d, output must name no code:\n%s", code, out)
	}
	if _, err := os.Stat(filepath.Join(pre, PreseedCodeFile)); err != nil {
		t.Fatalf("a failed enrolment must keep the code file for a retry: %v", err)
	}
	assertNothingSaved(t)
}

func TestPreseedRefusesACodeFileOthersCanRead(t *testing.T) {
	g, pre := preseedRig(t)
	if err := os.Chmod(filepath.Join(pre, PreseedCodeFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out := run(t, "", "enroll", "--preseed", pre); code == 0 {
		t.Fatalf("a world-readable code file was used:\n%s", out)
	}
	if g.box.count() != 0 {
		t.Fatal("the code was sent")
	}
}

func TestPreseedWithoutAPinFileIsRefusedBeforeTheCodeIsSent(t *testing.T) {
	g, pre := preseedRig(t)
	if err := os.RemoveAll(filepath.Join(pre, "bundle")); err != nil {
		t.Fatal(err)
	}
	code, out := run(t, "", "enroll", "--preseed", pre)
	if code == 0 || g.box.count() != 0 {
		t.Fatalf("exit %d, %d requests:\n%s", code, g.box.count(), out)
	}
	if !strings.Contains(out, "bundle") {
		t.Fatalf("say the pin file is missing:\n%s", out)
	}
}

func TestPostinstEnrolsFromAPreseededCodeBeforeTheServiceStarts(t *testing.T) {
	g := newScriptRig(t, true)
	etc := filepath.Join(g.root, "etc", "amastan-agent")
	if err := os.MkdirAll(etc, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(etc, "enrol-code"), []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := g.run(t, "postinst", "configure")
	if err != nil {
		t.Fatalf("a failed preseeded enrolment must not fail the install (the agent stand-in exits 1): %v\n%s", err, out)
	}
	calls := g.calls(t)
	enrol := indexOf(calls, "amastan-agent enroll --preseed "+etc+" ")
	start := indexOf(calls, "deb-systemd-invoke start amastan-agent.service")
	if enrol < 0 || start < 0 || enrol > start {
		t.Fatalf("enrol from the preseed, then start the service: %v", calls)
	}
	if !strings.Contains(calls[enrol], "PILOT_STATE_DIR="+filepath.Join(g.root, "var", "lib", "amastan-agent")) {
		t.Errorf("the enrolment must write the service's state dir: %s", calls[enrol])
	}
	if !strings.Contains(out, "not enrolled") {
		t.Errorf("a failed preseeded enrolment must say so:\n%s", out)
	}
}

// --- row 23: the first-run window after a double-click install -----------------------------------

// fakeLoginctl answers list-sessions and show-session -p X --value from a table.
func fakeLoginctl(t *testing.T, g *scriptRig, sessions map[string]map[string]string) {
	t.Helper()
	var b strings.Builder
	b.WriteString("#!/bin/sh\necho \"loginctl $*\" >> " + g.log + "\n")
	b.WriteString("if [ \"$1\" = list-sessions ]; then\n")
	for id, p := range sessions {
		b.WriteString("  echo '" + id + " " + p["User"] + " " + p["Name"] + " seat0 tty2'\n")
	}
	b.WriteString("  exit 0\nfi\n")
	b.WriteString("if [ \"$1\" = show-session ]; then\n  case \"$2 $4\" in\n")
	for id, p := range sessions {
		for k, v := range p {
			b.WriteString("  '" + id + " " + k + "') echo '" + v + "' ;;\n")
		}
	}
	b.WriteString("  esac\n  exit 0\nfi\nexit 1\n")
	if err := os.WriteFile(filepath.Join(g.bin, "loginctl"), []byte(b.String()), 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestPostinstOpensTheFirstRunWindowForWhoeverIsAtTheScreen(t *testing.T) {
	g := newScriptRig(t, true)
	fakeLoginctl(t, g, map[string]map[string]string{
		"2":  {"User": "1000", "Name": "alice", "Type": "wayland", "Class": "user", "Remote": "no", "State": "active"},
		"5":  {"User": "1001", "Name": "bob", "Type": "tty", "Class": "user", "Remote": "yes", "State": "active"},
		"c1": {"User": "120", "Name": "gdm", "Type": "wayland", "Class": "greeter", "Remote": "no", "State": "online"},
	})
	if out, err := g.run(t, "postinst", "configure"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	calls := g.calls(t)
	if indexOf(calls, "systemctl --user -M alice@ start amastan-agent-session.service") < 0 {
		t.Fatalf("the signed-in desktop user's helper was not started: %v", calls)
	}
	for _, c := range calls {
		if strings.Contains(c, "bob@") || strings.Contains(c, "gdm@") {
			t.Errorf("a helper for a non-graphical or greeter session: %s", c)
		}
	}
	if start := indexOf(calls, "deb-systemd-invoke start amastan-agent.service"); start > indexOf(calls, "systemctl --user -M alice@") {
		t.Errorf("the service starts before the helper (the window asks it whether the PC is enrolled): %v", calls)
	}
}

func TestPostinstOnUpgradeRestartsOnlyRunningHelpers(t *testing.T) {
	g := newScriptRig(t, true)
	fakeLoginctl(t, g, map[string]map[string]string{
		"2": {"User": "1000", "Name": "alice", "Type": "x11", "Class": "user", "Remote": "no", "State": "active"},
	})
	if out, err := g.run(t, "postinst", "configure", "1.1.0"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if indexOf(g.calls(t), "systemctl --user -M alice@ try-restart amastan-agent-session.service") < 0 {
		t.Fatalf("an upgrade restarts the running helper on the new binary: %v", g.calls(t))
	}
}

// --- row 24: the README is the mass-deployment guide ----------------------------------------------

func TestBuildDebShipsTheDeploymentGuide(t *testing.T) {
	guide := readPkg(t, "README.md")
	for _, want := range []string{"/etc/amastan-agent/enrol-code", "/etc/amastan-agent/bundle/", "appliance-address.json",
		"ansible", "Landscape", "apt install", "amastan-agent status", "8010", "8443"} {
		if !strings.Contains(guide, want) {
			t.Errorf("README lacks %q", want)
		}
	}
	if regexp.MustCompile(`192\.168\.12[23]\.\d+|0\.0\.0\.0`).MatchString(guide) {
		t.Error("README names a lab address or the wildcard address")
	}
	deb, out, err := buildDeb(t, "")
	if err != nil {
		t.Fatalf("build-deb.sh: %v\n%s", err, out)
	}
	if !regexp.MustCompile(`-rw-r--r-- root/root .* \./usr/share/doc/amastan-agent/README\.md\n`).MatchString(debContents(t, deb)) {
		t.Errorf("the package does not ship the guide")
	}
}

func TestBuildDebArm64(t *testing.T) {
	if _, err := exec.LookPath("dpkg-deb"); err != nil {
		t.Skip("dpkg-deb not on this host")
	}
	bin := filepath.Join(t.TempDir(), "amastan-agent")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cmd := exec.Command("/bin/sh", pkgFile(t, "build-deb.sh"), "--binary", bin, "--version", "1.1.0", "--out", dir, "--arch", "arm64")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "TMPDIR=" + os.TempDir()}
	if raw, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, raw)
	}
	got, err := exec.Command("dpkg-deb", "-f", filepath.Join(dir, "amastan-agent_1.1.0_arm64.deb"), "Architecture").Output()
	if err != nil || strings.TrimSpace(string(got)) != "arm64" {
		t.Fatalf("Architecture=%q %v", got, err)
	}
	cmd = exec.Command("/bin/sh", pkgFile(t, "build-deb.sh"), "--binary", bin, "--version", "1.1.0", "--out", dir, "--arch", "i386")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "TMPDIR=" + os.TempDir()}
	if raw, err := cmd.CombinedOutput(); err == nil {
		t.Fatalf("an architecture the agent is not built for was accepted:\n%s", raw)
	}
}

// httpRefusal answers like the sidecar refusing a code, echoing it (the agent must not print it).
func httpRefusal(code string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"detail":"invalid code `+code+`"}`, http.StatusBadRequest)
	})
}
