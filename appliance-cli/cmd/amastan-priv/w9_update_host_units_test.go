package main

// W9-1e (design w9-1-siem-tls §14.16): behaviour of the update's stack restart. It installs the
// shipped host files, reloads systemd and try-restarts the host firewall before the stack
// restart; any failure stops it before the stack restarts.

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

var w9HostSources = map[string]string{
	"packaging/image/files/amastan-stack-up":                                     "/usr/local/sbin/amastan-stack-up",
	"packaging/image/files/amastan-stack.service":                                "/etc/systemd/system/amastan-stack.service",
	"packaging/image/files/amastan-host-firewall.service":                        "/etc/systemd/system/amastan-host-firewall.service",
	"packaging/host/firewall/amastan-host-firewall-check.service":                "/etc/systemd/system/amastan-host-firewall-check.service",
	"packaging/host/firewall/amastan-host-firewall-check.timer":                  "/etc/systemd/system/amastan-host-firewall-check.timer",
	"packaging/host/firewall/docker.service.d-amastan-host-firewall.conf":        "/etc/systemd/system/docker.service.d/10-amastan-host-firewall.conf",
	"packaging/host/firewall/amastan-stack.service.d-amastan-host-firewall.conf": "/etc/systemd/system/amastan-stack.service.d/10-amastan-host-firewall.conf",
}

// w9RefreshRoot lays the shipped sources under <root>/opt/amastan as the update writes them
// (0640) and records systemctl and the stack restart in calls.
func w9RefreshRoot(t *testing.T) (root string, calls *[]string) {
	t.Helper()
	root = updateLiveRoot(t)
	opt := filepath.Join(root, "opt/amastan")
	for src := range w9HostSources {
		p := filepath.Join(opt, src)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("new "+src+"\n"), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	// W9-SEC1 R5: the gated root scripts and the selftest unit are shipped too (setup only).
	r5 := []string{w9sec1Selftest}
	for src := range w9sec1RootScripts {
		r5 = append(r5, src)
	}
	for _, src := range r5 {
		if err := os.WriteFile(filepath.Join(opt, src), []byte("new "+src+"\n"), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	// W9 item 7 round 2 (Q-UNITS): the other shipped units the refresh installs (setup only).
	w97LayUnitSources(t, root)
	// W9 item 7 round 3 (Q-HARDEN): the two security files and a passing sshd -t (setup only).
	w97LayHardenSources(t, root)
	w97FakeSSH(t, root)
	// W9 item 7 rebase round, B (Q-B-ASSERT): the box's sshd_config, the Ubuntu default (setup only).
	if err := os.MkdirAll(filepath.Join(root, "etc/ssh/sshd_config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/ssh/sshd_config"), []byte("Include /etc/ssh/sshd_config.d/*.conf\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// W9-SEC1 R4: amastan-wait-online is shipped too (setup only).
	for _, rel := range []string{"packaging/host/firewall/amastan-host-firewall.sh", "packaging/host/firewall/amastan-egress-state-write", "packaging/host/firewall/amastan-wait-online"} {
		if err := os.WriteFile(filepath.Join(opt, rel), []byte("#!/bin/sh\n"), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	var got []string
	testSystemctl = func(args ...string) error { got = append(got, "systemctl "+strings.Join(args, " ")); return nil }
	testStackRestarter = func() error { got = append(got, "stack restart"); return nil }
	t.Cleanup(func() { testSystemctl = nil; testStackRestarter = nil })
	return root, &got
}

func TestTheUpdateRestartInstallsReloadsTryRestartsThenRestarts(t *testing.T) {
	root, calls := w9RefreshRoot(t)
	// An old unit in place is replaced, not appended to.
	old := filepath.Join(root, "etc/systemd/system/amastan-stack.service")
	if err := os.MkdirAll(filepath.Dir(old), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(old, []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := liveUpdateStackRestart(); err != nil {
		t.Fatalf("update restart: %v", err)
	}
	want := []string{"systemctl daemon-reload", "systemctl try-restart amastan-host-firewall.service", "stack restart"}
	if !reflect.DeepEqual(*calls, want) {
		t.Fatalf("calls %v, want %v", *calls, want)
	}
	for src, dst := range w9HostSources {
		p := filepath.Join(root, strings.TrimPrefix(dst, "/"))
		b, err := os.ReadFile(p)
		if err != nil || string(b) != "new "+src+"\n" {
			t.Fatalf("%s: %v %q", dst, err, b)
		}
		st, _ := os.Stat(p)
		mode := os.FileMode(0o644)
		if strings.HasSuffix(dst, "amastan-stack-up") {
			mode = 0o755
		}
		if st.Mode().Perm() != mode {
			t.Fatalf("%s mode %v, want %v", dst, st.Mode().Perm(), mode)
		}
	}
	for _, rel := range []string{"packaging/host/firewall/amastan-host-firewall.sh", "packaging/host/firewall/amastan-egress-state-write"} {
		st, err := os.Stat(filepath.Join(root, "opt/amastan", rel))
		if err != nil || st.Mode().Perm() != 0o755 {
			t.Fatalf("%s: %v, want 0755", rel, err)
		}
	}
	left, _ := filepath.Glob(filepath.Join(root, "etc/systemd/system/.amastan-refresh.*"))
	if len(left) != 0 {
		t.Fatalf("temp files left: %v", left)
	}
}

func TestAMissingShippedSourceFailsBeforeAnyReloadOrRestart(t *testing.T) {
	root, calls := w9RefreshRoot(t)
	if err := os.Remove(filepath.Join(root, "opt/amastan/packaging/image/files/amastan-host-firewall.service")); err != nil {
		t.Fatal(err)
	}
	if err := liveUpdateStackRestart(); err == nil {
		t.Fatal("a missing unit source must fail the update restart")
	}
	if len(*calls) != 0 {
		t.Fatalf("nothing may be reloaded or restarted: %v", *calls)
	}
}

func TestAFailedFirewallTryRestartStopsTheStackRestart(t *testing.T) {
	_, calls := w9RefreshRoot(t)
	testSystemctl = func(args ...string) error {
		*calls = append(*calls, "systemctl "+strings.Join(args, " "))
		if args[0] == "try-restart" {
			return errors.New("test: firewall refused")
		}
		return nil
	}
	err := liveUpdateStackRestart()
	if err == nil || !strings.Contains(err.Error(), "firewall refused") {
		t.Fatalf("want the firewall failure, got %v", err)
	}
	for _, c := range *calls {
		if c == "stack restart" {
			t.Fatalf("the stack restarted after a failed refresh: %v", *calls)
		}
	}
}

func TestOtherStackRestartsDoNotRefreshHostUnits(t *testing.T) {
	_, calls := w9RefreshRoot(t)
	if err := liveStackRestart(); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(*calls, []string{"stack restart"}) {
		t.Fatalf("plain restart ran %v", *calls)
	}
}
