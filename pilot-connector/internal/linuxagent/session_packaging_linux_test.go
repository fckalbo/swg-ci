//go:build linux

package linuxagent

import (
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// W7-LINUX L4 item 1: the session helper starts in every graphical session as the signed-in user:
// a systemd --user unit enabled for all users, with an XDG autostart entry as the fallback outside
// systemd-managed sessions (hidden under systemd, so it never runs twice; the helper also takes a
// per-user lock). The menu entry opens the status window and the enrolment window.

func readPkg(t *testing.T, name string) string {
	t.Helper()
	raw, err := os.ReadFile(pkgFile(t, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestSessionUserUnitRunsAsTheUserInTheGraphicalSession(t *testing.T) {
	u := readPkg(t, "amastan-agent-session.service")
	for _, want := range []string{
		"\nExecStart=/usr/bin/amastan-agent session\n", "\nPartOf=graphical-session.target\n",
		"\nAfter=graphical-session.target\n", "\nWantedBy=graphical-session.target\n",
		"\nConditionUser=!@system\n", "\nRestart=on-failure\n",
	} {
		if !strings.Contains(u, want) {
			t.Errorf("user unit lacks %q", strings.TrimSpace(want))
		}
	}
	for _, bad := range []string{"\nUser=", "\nGroup=", "sudo", "pkexec", "0.0.0.0"} {
		if strings.Contains(u, bad) {
			t.Errorf("user unit has %q: it runs as the session's user and nothing else", bad)
		}
	}
	sa, err := exec.LookPath("systemd-analyze")
	if err != nil {
		t.Skip("systemd-analyze not on this host")
	}
	dir := t.TempDir()
	stub := dir + "/amastan-agent"
	if err := os.WriteFile(stub, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	path := dir + "/amastan-agent-session.service"
	if err := os.WriteFile(path, []byte(strings.Replace(u, "ExecStart=/usr/bin/amastan-agent", "ExecStart="+stub, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(sa, "--user", "verify", "--man=no", path).CombinedOutput()
	if err != nil || strings.Contains(string(out), "amastan-agent-session.service:") {
		t.Fatalf("systemd-analyze --user verify: %v\n%s", err, out)
	}
}

func TestSessionAutostartIsTheFallbackAndTheMenuOpensStatusAndEnrol(t *testing.T) {
	a := readPkg(t, "amastan-agent-session.desktop")
	for _, want := range []string{"\nExec=/usr/bin/amastan-agent session\n", "\nX-GNOME-HiddenUnderSystemd=true\n", "\nNoDisplay=true\n", "\nType=Application\n"} {
		if !strings.Contains(a, want) {
			t.Errorf("autostart entry lacks %q", strings.TrimSpace(want))
		}
	}
	m := readPkg(t, "amastan-agent.desktop")
	for _, want := range []string{"\nExec=/usr/bin/amastan-agent session --status\n", "\nExec=/usr/bin/amastan-agent session --enrol\n",
		"\nName[fr]=", "\nName[ar]=", "\nActions=enrol;\n"} {
		if !strings.Contains(m, want) {
			t.Errorf("menu entry lacks %q", strings.TrimSpace(want))
		}
	}
	if v, err := exec.LookPath("desktop-file-validate"); err == nil {
		out, err := exec.Command(v, pkgFile(t, "amastan-agent-session.desktop"), pkgFile(t, "amastan-agent.desktop")).CombinedOutput()
		if err != nil || len(strings.TrimSpace(string(out))) > 0 {
			t.Errorf("desktop-file-validate: %v\n%s", err, out)
		}
	}
}

func TestBuildDebShipsTheSessionHelperFiles(t *testing.T) {
	deb, out, err := buildDeb(t, "")
	if err != nil {
		t.Fatalf("build-deb.sh: %v\n%s", err, out)
	}
	c := debContents(t, deb)
	for _, want := range []*regexp.Regexp{
		regexp.MustCompile(`-rw-r--r-- root/root .* \./usr/lib/systemd/user/amastan-agent-session\.service\n`),
		regexp.MustCompile(`lrwxrwxrwx root/root .* \./usr/lib/systemd/user/graphical-session\.target\.wants/amastan-agent-session\.service -> \.\./amastan-agent-session\.service\n`),
		regexp.MustCompile(`-rw-r--r-- root/root .* \./etc/xdg/autostart/amastan-agent-session\.desktop\n`),
		regexp.MustCompile(`-rw-r--r-- root/root .* \./usr/share/applications/amastan-agent\.desktop\n`),
	} {
		if !want.MatchString(c) {
			t.Errorf("package lacks %s:\n%s", want, c)
		}
	}
	noWritableEntries(t, c)
}
