package main

// W9-1e (design w9-1-siem-tls §14.16): an update's stack restart first re-installs the host
// files the update shipped under /opt/amastan (config_paths) where the image install put them
// (packaging/image/scripts/01-install-amastan-host.sh), reloads systemd and try-restarts the host
// firewall, so the egress SNAT, the state writer and the new stack-up are live before the stack
// starts. Only the update path does this; other restarts stay plain (liveStackRestart).

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

// testSystemctl replaces systemctl in the refresh under a test live root (tests only).
var testSystemctl func(args ...string) error

// liveUpdateStackRestart is deps.StackRestart for apply, stage, rollback and boot recover.
func liveUpdateStackRestart() error {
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
	}
	root := update.InstallRoot()
	for _, f := range files {
		if err := installHostFile(filepath.Join(root, f.src), priv.PathInRoot(f.dst), f.mode); err != nil {
			return err
		}
	}
	for _, rel := range []string{
		"packaging/host/firewall/amastan-host-firewall.sh",
		"packaging/host/firewall/amastan-egress-state-write",
		// W9-SEC1 R4: run in place as systemd-networkd-wait-online's ExecStart (drop-in 90-amastan).
		"packaging/host/firewall/amastan-wait-online",
	} {
		if err := os.Chmod(filepath.Join(root, rel), 0o755); err != nil {
			return fmt.Errorf("chmod 0755 %s: %w", rel, err)
		}
	}
	if err := refreshSystemctl("daemon-reload"); err != nil {
		return err
	}
	return refreshSystemctl("try-restart", "amastan-host-firewall.service")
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

// installHostFile writes src to dst through a temp file in dst's directory (mode, root owner on
// the live root, fsync, rename): a reader never sees half a unit. A missing source fails.
func installHostFile(src, dst string, mode os.FileMode) (err error) {
	st, err := os.Lstat(src)
	if err != nil {
		return fmt.Errorf("host unit source %s: %w", src, err)
	}
	if !st.Mode().IsRegular() || st.Size() > 1<<20 {
		return fmt.Errorf("host unit source %s is not a regular file of at most 1 MiB", src)
	}
	body, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".amastan-refresh.*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(name)
		}
	}()
	if _, err = tmp.Write(body); err != nil {
		return err
	}
	if err = tmp.Chmod(mode); err != nil {
		return err
	}
	if priv.LiveRoot() == "/" {
		if err = tmp.Chown(0, 0); err != nil {
			return err
		}
	}
	if err = tmp.Sync(); err != nil {
		return err
	}
	if err = tmp.Close(); err != nil {
		return err
	}
	if err = os.Rename(name, dst); err != nil {
		return err
	}
	return nil
}
