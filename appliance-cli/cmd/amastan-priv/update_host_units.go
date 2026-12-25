package main

// W9-1e (design w9-1-siem-tls §14.16): an update's stack restart first re-installs the host
// files the update shipped under /opt/amastan (config_paths) where the image install put them
// (packaging/image/scripts/01-install-amastan-host.sh), reloads systemd and try-restarts the host
// firewall, so the egress SNAT, the state writer and the new stack-up are live before the stack
// starts. Only the update path does this; other restarts stay plain (liveStackRestart).

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

// testSystemctl replaces systemctl in the refresh under a test live root (tests only).
var testSystemctl func(args ...string) error

// liveUpdateStackRestart is deps.StackRestart for apply, stage, rollback and boot recover. In a
// rollback (state rolling_back) the host files are already back as they were (the rollback restored
// the refresh's record, internal/update/hostfiles.go): nothing is installed from the sources, which
// the rollback may have removed; systemd is reloaded and the firewall and stack restarted.
func liveUpdateStackRestart() error {
	if updateRollingBack() {
		return liveRollbackStackRestart()
	}
	if err := liveRefreshHostUnits(); err != nil {
		return fmt.Errorf("update: refresh the host units before the stack restart: %w", err)
	}
	return liveStackRestart()
}

type hostUnitFile struct {
	src  string // under the install root
	dst  string // host path
	mode os.FileMode
}

// liveRefreshHostUnits installs the shipped sources (units, stack-up and the gated root scripts),
// gives the firewall script, the state writer and wait-online their exec bit back (the update
// writes config files 0640), reloads systemd and try-restarts amastan-host-firewall.service. Any
// failure fails the update (its rollback puts the previous sources back and runs this again).
func liveRefreshHostUnits() error {
	files := []hostUnitFile{
		{"packaging/image/files/amastan-stack-up", "/usr/local/sbin/amastan-stack-up", 0o755},
		{"packaging/image/files/amastan-stack.service", "/etc/systemd/system/amastan-stack.service", 0o644},
		{"packaging/image/files/amastan-host-firewall.service", "/etc/systemd/system/amastan-host-firewall.service", 0o644},
		{"packaging/host/firewall/amastan-host-firewall-check.service", "/etc/systemd/system/amastan-host-firewall-check.service", 0o644},
		{"packaging/host/firewall/amastan-host-firewall-check.timer", "/etc/systemd/system/amastan-host-firewall-check.timer", 0o644},
		{"packaging/host/firewall/docker.service.d-amastan-host-firewall.conf", "/etc/systemd/system/docker.service.d/10-amastan-host-firewall.conf", 0o644},
		{"packaging/host/firewall/amastan-stack.service.d-amastan-host-firewall.conf", "/etc/systemd/system/amastan-stack.service.d/10-amastan-host-firewall.conf", 0o644},
		// W9-SEC1 R5 (review A P1): the gated root scripts systemd runs, where and as
		// 01-install-amastan-host.sh installs them, so no pre-gate copy stays (it runs unscrubbed).
		{"packaging/image/files/amastan-grow-root", "/usr/local/sbin/amastan-grow-root", 0o755},
		{"packaging/image/files/amastan-grow-later", "/usr/local/sbin/amastan-grow-later", 0o755},
		{"packaging/image/files/amastan-grow-later", "/usr/lib/amastan/amastan-grow-later", 0o755},
		{"packaging/image/files/amastan-data-disk-enrol", "/usr/local/sbin/amastan-data-disk-enrol", 0o755},
		{"packaging/image/files/amastan-data-disk-enrol", "/usr/lib/amastan/amastan-data-disk-enrol", 0o755},
		{"packaging/image/files/amastan-data-disk-boot", "/usr/local/sbin/amastan-data-disk-boot", 0o755},
		{"packaging/image/files/amastan-token-renew", "/usr/local/sbin/amastan-token-renew", 0o755},
		{"packaging/image/files/amastan-ca-activated", "/usr/local/sbin/amastan-ca-activated", 0o755},
		// W9-SEC1 R5 (review A P2): the selftest unit carries its root on the command line.
		{"packaging/image/files/amastan-selftest.service", "/etc/systemd/system/amastan-selftest.service", 0o644},
		// W9 item 7 round 2, Q-UNITS (A): the other units the image installs and the release changed,
		// where 01-install-amastan-host.sh puts them. Installed and reloaded, never restarted here:
		// each applies at its next start or the next reboot (the update's result lists them).
		{"packaging/image/files/amastan-agent.service", "/etc/systemd/system/amastan-agent.service", 0o644},
		{"packaging/image/files/amastan-token-renew.service", "/etc/systemd/system/amastan-token-renew.service", 0o644},
		{"packaging/image/files/amastan-ca-activated.path", "/etc/systemd/system/amastan-ca-activated.path", 0o644},
		{"packaging/image/files/amastan-ca-activated.service", "/etc/systemd/system/amastan-ca-activated.service", 0o644},
		{"packaging/image/files/amastan-data-disk-boot.service", "/etc/systemd/system/amastan-data-disk-boot.service", 0o644},
		{"packaging/image/files/amastan-stack.service.d-data-disk-mount.conf", "/usr/lib/amastan/amastan-stack.service.d-data-disk-mount.conf", 0o644},
		{"packaging/image/files/docker.service.d-data-disk-mount.conf", "/usr/lib/amastan/docker.service.d-data-disk-mount.conf", 0o644},
		// W9 item 7 round 3 (Q-HARDEN): the two security files 04-harden-os.sh installs, 0644. No
		// restart: sshd reads its drop-in at its next start, systemd-sysctl at the next boot. The
		// sshd file is checked with sshd -t first (checkSSHDDropIn).
		{"packaging/image/files/sshd_config.d-amastan-hardening.conf", "/etc/ssh/sshd_config.d/40-amastan-hardening.conf", 0o644},
		{"packaging/image/files/sysctl.d-99-amastan-hardening.conf", "/etc/sysctl.d/99-amastan-hardening.conf", 0o644},
	}
	root := update.InstallRoot()
	lastRefreshUnits = nil
	lastRefreshNotes = nil
	var notes []string
	// Nothing is installed until every source is a shipped file and a new sshd drop-in passes
	// sshd -t; then each host file's prior state goes into the rollback point (a rollback puts it
	// back exactly, internal/update/hostfiles.go).
	dsts := make([]string, 0, len(files))
	for _, f := range files {
		if _, err := readHostSource(root, f.src); err != nil {
			return err
		}
		dsts = append(dsts, f.dst)
	}
	for _, f := range files {
		if strings.HasPrefix(f.dst, "/etc/ssh/sshd_config.d/") {
			included, err := checkSSHDDropIn(filepath.Join(root, f.src))
			if err != nil {
				return err
			}
			if !included {
				notes = append(notes, noteSSHDHardeningNotIncluded)
			}
		}
	}
	if err := update.RecordHostFilesPrior(dsts); err != nil {
		return fmt.Errorf("record the host files before the refresh: %w", err)
	}
	var changed []update.UnitChange
	for _, f := range files {
		same := sameFileBytes(root, f.src, f.dst)
		if err := installHostFile(root, f.src, f.dst, f.mode); err != nil {
			return err
		}
		if u, ok := unitOf(f.dst); ok && !same {
			changed = append(changed, u)
		}
	}
	lastRefreshUnits = changed
	lastRefreshNotes = notes
	for _, rel := range []string{
		"packaging/host/firewall/amastan-host-firewall.sh",
		"packaging/host/firewall/amastan-egress-state-write",
		// W9-SEC1 R4: run in place as systemd-networkd-wait-online's ExecStart (drop-in 90-amastan).
		"packaging/host/firewall/amastan-wait-online",
	} {
		if err := chmodUnder(root, rel, 0o755); err != nil {
			return fmt.Errorf("chmod 0755 %s: %w", rel, err)
		}
	}
	if err := refreshSystemctl("daemon-reload"); err != nil {
		return err
	}
	return refreshSystemctl("try-restart", "amastan-host-firewall.service")
}

// updateRollingBack: this restart is a rollback's (the state records rolling_back).
func updateRollingBack() bool {
	st, err := update.LoadState()
	return err == nil && st != nil && st.Phase == update.PhaseRollingBack
}

// liveRollbackStackRestart: after a rollback put the host files back, systemd reads them again,
// the host firewall is try-restarted (as the refresh does) and the stack restarted; nothing is
// installed from the sources.
func liveRollbackStackRestart() error {
	lastRefreshUnits = nil
	lastRefreshNotes = nil
	if err := refreshSystemctl("daemon-reload"); err != nil {
		return fmt.Errorf("update: reload the host units the rollback put back: %w", err)
	}
	if err := refreshSystemctl("try-restart", "amastan-host-firewall.service"); err != nil {
		return fmt.Errorf("update: reload the host units the rollback put back: %w", err)
	}
	return liveStackRestart()
}

// readHostSource reads a refresh source: a regular file of at most 1 MiB under the install root,
// opened once without following a symlink on the file or a directory above it (W9 item 7 rebase
// round, C).
func readHostSource(root, rel string) ([]byte, error) {
	src := filepath.Join(root, rel)
	f, err := update.OpenUntrustedUnder(root, rel)
	if err != nil {
		return nil, fmt.Errorf("host unit source %s: %w", src, err)
	}
	defer f.Close()
	body, err := io.ReadAll(io.LimitReader(f, 1<<20+1))
	if err != nil {
		return nil, fmt.Errorf("host unit source %s: %w", src, err)
	}
	if len(body) > 1<<20 {
		return nil, fmt.Errorf("host unit source %s is not a regular file of at most 1 MiB", src)
	}
	return body, nil
}

// chmodUnder sets mode on root/rel, opened without following a symlink.
func chmodUnder(root, rel string, mode os.FileMode) error {
	f, err := update.OpenUntrustedUnder(root, rel)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Chmod(mode)
}

// checkSSHDDropIn runs sshd -t on a private copy of the box's sshd tree as it will be after the
// install (buildSSHDCheckTree: the main file copied, its Include of sshd_config.d pointed at a copy
// holding the new drop-in and every other live one but the old 40-), with a throwaway ed25519 host
// key (a product box may have none). Both live in a private 0700 directory removed afterwards;
// /run/sshd (sshd -t needs it) is made only when missing, and removed again. included reports
// whether the box's sshd_config includes sshd_config.d (if not, sshd will not read the drop-in).
func checkSSHDDropIn(src string) (included bool, err error) {
	dir, err := os.MkdirTemp("", "amastan-sshd-check.")
	if err != nil {
		return false, fmt.Errorf("sshd -t %s: %w", src, err)
	}
	defer func() {
		if rerr := os.RemoveAll(dir); rerr != nil && err == nil {
			err = fmt.Errorf("sshd -t %s: remove %s: %w", src, dir, rerr)
		}
	}()
	if err := os.Chmod(dir, 0o700); err != nil {
		return false, fmt.Errorf("sshd -t %s: %w", src, err)
	}
	main, included, err := buildSSHDCheckTree(dir, src)
	if err != nil {
		return false, err
	}
	key := filepath.Join(dir, "hostkey")
	if out, err := priv.Command(priv.ResolveSSHKeygenBin(), "-q", "-t", "ed25519", "-N", "", "-C", "amastan-sshd-check", "-f", key).CombinedOutput(); err != nil {
		return false, fmt.Errorf("sshd -t %s: throwaway host key: %w: %s", src, err, bytes.TrimSpace(out))
	}
	privsep := priv.PathInRoot("/run/sshd")
	if _, err := os.Lstat(privsep); errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(filepath.Dir(privsep), 0o755); err != nil {
			return false, fmt.Errorf("sshd -t %s: %w", src, err)
		}
		if err := os.Mkdir(privsep, 0o755); err != nil {
			return false, fmt.Errorf("sshd -t %s: make /run/sshd: %w", src, err)
		}
		defer func() {
			if rerr := os.Remove(privsep); rerr != nil && err == nil {
				err = fmt.Errorf("sshd -t %s: remove /run/sshd: %w", src, rerr)
			}
		}()
	} else if err != nil {
		return false, fmt.Errorf("sshd -t %s: %w", src, err)
	}
	if out, err := priv.Command(priv.ResolveSSHDBin(), "-t", "-f", main, "-h", key).CombinedOutput(); err != nil {
		return false, fmt.Errorf("sshd -t refuses %s (nothing installed): %w: %s", src, err, bytes.TrimSpace(out))
	}
	return included, nil
}

// lastRefreshNotes: the notes of the last liveRefreshHostUnits (deps.Notes; the update result's
// "notes"): noteSSHDHardeningNotIncluded when the box's sshd_config does not include sshd_config.d.
var lastRefreshNotes []string

func refreshNotes() []string {
	return append([]string(nil), lastRefreshNotes...)
}

// lastRefreshUnits: the units the last liveRefreshHostUnits installed with new bytes (deps.UnitsChanged).
var lastRefreshUnits []update.UnitChange

func refreshUnitsChanged() []update.UnitChange {
	return append([]update.UnitChange(nil), lastRefreshUnits...)
}

// unitOf names the unit a refreshed host file is (a unit file, a drop-in, a drop-in template) and
// when it applies: the stack and the host firewall are restarted by the update itself, every other
// unit (and a drop-in template, copied at boot) at its next start or the next reboot. Programs (/usr/local/sbin, /usr/lib/amastan scripts)
// are not units.
func unitOf(dst string) (update.UnitChange, bool) {
	base := filepath.Base(dst)
	dir := filepath.Base(filepath.Dir(dst))
	var unit string
	switch {
	case strings.HasSuffix(dir, ".d") && strings.HasPrefix(dst, "/etc/systemd/system/"):
		unit = dir + "/" + base
	case strings.HasPrefix(dst, "/etc/systemd/system/"):
		unit = base
	case strings.HasPrefix(dst, "/usr/lib/amastan/") && strings.HasSuffix(base, ".conf"):
		unit = strings.Replace(base, ".service.d-", ".service.d/", 1)
	case strings.HasPrefix(dst, "/etc/ssh/sshd_config.d/"):
		unit = "ssh.service" // reads its drop-ins at its next start
	case strings.HasPrefix(dst, "/etc/sysctl.d/"):
		unit = "systemd-sysctl.service" // applies them at the next boot
	default:
		return update.UnitChange{}, false
	}
	applies := update.UnitAppliesNextStartOrReboot // a drop-in template too: amastan-data-disk-boot copies it at boot
	if strings.HasPrefix(dst, "/etc/systemd/system/") && (strings.HasPrefix(unit, "amastan-stack.service") || unit == "amastan-host-firewall.service") {
		applies = update.UnitAppliesNow
	}
	return update.UnitChange{Unit: unit, Path: dst, Applies: applies}, true
}

// sameFileBytes: the host file dst holds the source's bytes already (a missing or unreadable one
// is not the same).
func sameFileBytes(root, src, dst string) bool {
	a, err := readHostSource(root, src)
	if err != nil {
		return false
	}
	b, err := update.ReadHostFile(dst, 1<<20)
	return err == nil && b.Exists && bytes.Equal(a, b.Body)
}

func refreshSystemctl(args ...string) error {
	if priv.LiveRoot() != "/" {
		if testSystemctl != nil {
			return testSystemctl(args...)
		}
		return nil
	}
	out, err := priv.Command(priv.BinSystemctl, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %v: %w: %s", args, err, bytes.TrimSpace(out))
	}
	return nil
}

// installHostFile writes the source root/src to the host file dst (mode, root owner on the live
// root) through a temp file renamed over it, beneath the live root without following a symlink
// (update.WriteHostFile): a reader never sees half a unit, a symlinked directory is refused and a
// link at dst is replaced, never written through. A missing source fails.
func installHostFile(root, src, dst string, mode os.FileMode) error {
	body, err := readHostSource(root, src)
	if err != nil {
		return err
	}
	uid, gid := -1, -1
	if priv.LiveRoot() == "/" {
		uid, gid = 0, 0
	}
	return update.WriteHostFile(dst, body, uint32(mode.Perm()), uid, gid)
}
