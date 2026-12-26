//go:build linux

package linuxagent

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// W7-LINUX L2 N1 (parity row 10): the boot unit that puts the anti-bypass table back before the
// network is up (the Windows rules persist across a reboot; nftables does not). It runs once,
// as root, with only CAP_NET_ADMIN, and goes with the package: postinst enables it, apt remove
// masks it, apt purge purges it, like the service unit.

const fwUnit = "amastan-agent-firewall.service"

func TestFirewallUnitRestoresTheTableBeforeTheNetworkIsUp(t *testing.T) {
	path := pkgFile(t, fwUnit)
	u := unitKeys(t, path)
	one(t, u, "Unit", "DefaultDependencies", "no")
	one(t, u, "Unit", "Before", "network-pre.target")
	one(t, u, "Unit", "Wants", "network-pre.target")
	one(t, u, "Unit", "After", "local-fs.target")
	one(t, u, "Service", "Type", "oneshot")
	one(t, u, "Service", "ExecStart", "/usr/bin/amastan-agent firewall-restore")
	one(t, u, "Service", "Environment", "PILOT_STATE_DIR=/var/lib/amastan-agent")
	one(t, u, "Service", "User", "root")
	one(t, u, "Service", "CapabilityBoundingSet", "CAP_NET_ADMIN")
	one(t, u, "Service", "RestrictAddressFamilies", "AF_UNIX AF_NETLINK")
	one(t, u, "Service", "NoNewPrivileges", "yes")
	one(t, u, "Service", "ProtectSystem", "strict")
	one(t, u, "Service", "ProtectHome", "yes")
	one(t, u, "Service", "StateDirectory", "amastan-agent")
	one(t, u, "Service", "StateDirectoryMode", "0700")
	one(t, u, "Service", "UMask", "0077")
	// sysinit.target, as nftables.service: it runs on every boot, before any network unit.
	one(t, u, "Install", "WantedBy", "sysinit.target")
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), "0.0.0.0") || regexp.MustCompile(`192\.168\.12[23]\.`).Match(raw) {
		t.Error("the unit names a wildcard bind or a lab address")
	}
}

func TestFirewallUnitPassesSystemdAnalyzeVerify(t *testing.T) {
	sa, err := exec.LookPath("systemd-analyze")
	if err != nil {
		t.Skip("systemd-analyze not on this host")
	}
	dir := t.TempDir()
	stub := filepath.Join(dir, "amastan-agent")
	if err := os.WriteFile(stub, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(pkgFile(t, fwUnit))
	unit := strings.Replace(string(raw), "ExecStart=/usr/bin/amastan-agent firewall-restore", "ExecStart="+stub+" firewall-restore", 1)
	path := filepath.Join(dir, fwUnit)
	if err := os.WriteFile(path, []byte(unit), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(sa, "verify", "--man=no", path).CombinedOutput()
	if err != nil || strings.Contains(string(out), fwUnit+":") {
		t.Fatalf("systemd-analyze verify: %v\n%s", err, out)
	}
}

func TestPostinstEnablesTheFirewallUnit(t *testing.T) {
	g := newScriptRig(t, true)
	if out, err := g.run(t, "postinst", "configure"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	calls := g.calls(t)
	if indexOf(calls, "deb-systemd-helper enable "+fwUnit) < 0 {
		t.Errorf("postinst must enable %s: %v", fwUnit, calls)
	}
	// Nothing to restore at install: the service's first tick loads the table.
	if indexOf(calls, "deb-systemd-invoke start "+fwUnit) >= 0 {
		t.Errorf("postinst must not run the boot restore: %v", calls)
	}
}

func TestUninstallTakesTheFirewallUnitAway(t *testing.T) {
	g := newScriptRig(t, true)
	if out, err := g.run(t, "postrm", "remove"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if indexOf(g.calls(t), "deb-systemd-helper mask "+fwUnit) < 0 {
		t.Errorf("apt remove must mask %s: %v", fwUnit, g.calls(t))
	}
	g = newScriptRig(t, true)
	if out, err := g.run(t, "postrm", "purge"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	calls := g.calls(t)
	for _, want := range []string{"deb-systemd-helper purge " + fwUnit, "deb-systemd-helper unmask " + fwUnit} {
		if indexOf(calls, want) < 0 {
			t.Errorf("apt purge must run %q: %v", want, calls)
		}
	}
}

func TestBuildDebShipsTheFirewallUnit(t *testing.T) {
	deb, out, err := buildDeb(t, "")
	if err != nil {
		t.Fatalf("build-deb.sh: %v\n%s", err, out)
	}
	c := debContents(t, deb)
	if !regexp.MustCompile(`-rw-r--r-- root/root .* \./usr/lib/systemd/system/amastan-agent-firewall\.service\n`).MatchString(c) {
		t.Errorf("package lacks the firewall boot unit:\n%s", c)
	}
}
