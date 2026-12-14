package breakglass

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOpenSSHListensOnManagementOnly(t *testing.T) {
	testHostEnv(t)
	if err := OpenSSH("restrict,pty ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFrXwXOQ9EPhdW3sThw6HqGZ0+J5Ad3VNQvGGKhXvBwy", "10.0.2.15"); err != nil {
		t.Fatal(err)
	}
	sshd, err := os.ReadFile(ResolveSSHDListenConfPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(sshd), "\nListenAddress 10.0.2.15:22\n") {
		t.Fatalf("sshd listen conf:\n%s", sshd)
	}
	sock, err := os.ReadFile(ResolveSSHSocketDropinPath())
	if err != nil {
		t.Fatal(err)
	}
	// The empty ListenStream= must come first: it drops the default 0.0.0.0:22 / [::]:22.
	if !strings.Contains(string(sock), "[Socket]\nListenStream=\nListenStream=10.0.2.15:22\nFreeBind=yes\n") {
		t.Fatalf("socket drop-in:\n%s", sock)
	}
	if strings.HasPrefix(ResolveSSHSocketDropinPath(), "/etc/") || strings.HasPrefix(ResolveSSHDListenConfPath(), "/etc/") {
		t.Fatal("test wrote under /etc")
	}
	ctl, _ := os.ReadFile(filepath.Join(ResolveStateDir(), "ssh.ctl"))
	if !strings.HasPrefix(string(ctl), "systemctl daemon-reload\n") {
		t.Fatalf("daemon-reload must run before unmask/start:\n%s", ctl)
	}
}

func TestSSHSocketDropinIPv6(t *testing.T) {
	if got := sshSocketDropin("fd00::5"); !strings.Contains(got, "ListenStream=[fd00::5]:22\n") {
		t.Fatalf("got %q", got)
	}
}

func TestInstallRefusedWithoutManagementIP(t *testing.T) {
	testHostEnv(t)
	t.Setenv("AMASTAN_BREAKGLASS_MGMT_IP", "")
	t.Setenv("AMASTAN_BREAKGLASS_RUNTIME_ENV", filepath.Join(t.TempDir(), "none.env"))
	dir := t.TempDir()
	priv, pub := writePEMEd25519Keypair(t, dir)
	t.Setenv("AMASTAN_BREAKGLASS_VENDOR_PUB", pub)
	jsonPath := writeSignedBundle(t, dir, priv, validBundle("dep-testbox"))
	err := InstallBundle(jsonPath, time.Now())
	if !errors.Is(err, RefuseNoMgmtIP) {
		t.Fatalf("err=%v", err)
	}
	if _, err := os.Stat(ResolveAuthorizedKeysPath()); err == nil {
		t.Fatal("authorized_keys written without a management address")
	}
	lines, _ := ReadRecentAuditLines(5)
	if len(lines) == 0 || !strings.Contains(lines[len(lines)-1], "install-refused:management-address-not-set") {
		t.Fatalf("audit=%v", lines)
	}
}

func TestExpireTimerDropinIsUTC(t *testing.T) {
	got, err := expireTimerDropin("2026-11-20T18:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "\nOnCalendar=2026-11-20 18:00:00 UTC\n") {
		t.Fatalf("got %q", got)
	}
	got, err = expireTimerDropin("2026-11-20T19:00:00+01:00")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "OnCalendar=2026-11-20 18:00:00 UTC") {
		t.Fatalf("offset not normalised: %q", got)
	}
}

func TestBootCheckReopensOpenWindow(t *testing.T) {
	testHostEnv(t)
	dir := t.TempDir()
	priv, pub := writePEMEd25519Keypair(t, dir)
	t.Setenv("AMASTAN_BREAKGLASS_VENDOR_PUB", pub)
	if err := InstallBundle(writeSignedBundle(t, dir, priv, validBundle("dep-testbox")), time.Now()); err != nil {
		t.Fatal(err)
	}
	ctl := filepath.Join(ResolveStateDir(), "ssh.ctl")
	_ = os.Remove(ctl)
	if err := BootCheck(time.Now()); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(ctl)
	if !strings.Contains(string(raw), "systemctl start --no-block ssh.socket") {
		t.Fatalf("ssh not restarted at boot:\n%s", raw)
	}
	// Past not_after the boot check closes instead.
	_ = os.Remove(ctl)
	if err := BootCheck(time.Now().Add(100 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	raw, _ = os.ReadFile(ctl)
	if strings.Contains(string(raw), "start --no-block") || !strings.Contains(string(raw), "systemctl mask ssh.socket") {
		t.Fatalf("expired window not closed at boot:\n%s", raw)
	}
}

func TestParseSSHJournal(t *testing.T) {
	out := "2026-11-24T23:06:07+0000 bg1 sshd[1]: Accepted publickey for amastan-support from 10.0.2.2 port 5000 ssh2: ED25519 SHA256:abcDEF+/x\n" +
		"2026-11-24T23:06:07+0000 bg1 sshd[1]: pam_unix(sshd:session): session opened for user amastan-support\n" +
		"2026-11-24T23:06:09+0000 bg1 sshd[2]: Accepted publickey for amastan-support from 10.0.2.2 port 5001 ssh2: ED25519 SHA256:abcDEF+/x\n" +
		"-- cursor: s=0123;i=4f;b=9;m=1;t=2;x=3\n"
	ev, cur := parseSSHJournal(out)
	if len(ev) != 2 || ev[0] != "support-ssh-login from=10.0.2.2 key=SHA256:abcDEF+/x" {
		t.Fatalf("events=%v", ev)
	}
	if cur != "s=0123;i=4f;b=9;m=1;t=2;x=3" {
		t.Fatalf("cursor=%q", cur)
	}
	if ev, cur := parseSSHJournal(""); len(ev) != 0 || cur != "" {
		t.Fatalf("empty: %v %q", ev, cur)
	}
}
