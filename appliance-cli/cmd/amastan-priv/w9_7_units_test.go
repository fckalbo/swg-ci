package main

// W9 item 7 round 2, Q-UNITS (A): the update's restart installs the shipped units where
// 01-install-amastan-host.sh puts them (0644), then daemon-reload; it restarts none of them (they
// apply at that unit's next start or the next reboot).

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

var w97Units = map[string]string{
	"packaging/image/files/amastan-agent.service":                        "/etc/systemd/system/amastan-agent.service",
	"packaging/image/files/amastan-ca-activated.service":                 "/etc/systemd/system/amastan-ca-activated.service",
	"packaging/image/files/amastan-ca-activated.path":                    "/etc/systemd/system/amastan-ca-activated.path",
	"packaging/image/files/amastan-data-disk-boot.service":               "/etc/systemd/system/amastan-data-disk-boot.service",
	"packaging/image/files/amastan-token-renew.service":                  "/etc/systemd/system/amastan-token-renew.service",
	"packaging/image/files/amastan-stack.service.d-data-disk-mount.conf": "/usr/lib/amastan/amastan-stack.service.d-data-disk-mount.conf",
	"packaging/image/files/docker.service.d-data-disk-mount.conf":        "/usr/lib/amastan/docker.service.d-data-disk-mount.conf",
}

// w97LayUnitSources writes the Q-UNITS sources under <root>/opt/amastan as the update leaves them.
func w97LayUnitSources(t *testing.T, root string) {
	t.Helper()
	for src := range w97Units {
		p := filepath.Join(root, "opt/amastan", src)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("new "+src+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestW97TheUpdateRestartInstallsTheShippedUnitsAndRestartsNoneOfThem(t *testing.T) {
	root, calls := w9RefreshRoot(t)
	w97LayUnitSources(t, root)
	if err := liveUpdateStackRestart(); err != nil {
		t.Fatalf("update restart: %v", err)
	}
	for src, dst := range w97Units {
		p := filepath.Join(root, strings.TrimPrefix(dst, "/"))
		b, err := os.ReadFile(p)
		if err != nil || string(b) != "new "+src+"\n" {
			t.Errorf("%s not installed from %s: %v %q", dst, src, err, b)
			continue
		}
		if st, _ := os.Stat(p); st.Mode().Perm() != 0o644 {
			t.Errorf("%s mode %v, want 0644", dst, st.Mode().Perm())
		}
	}
	want := []string{"systemctl daemon-reload", "systemctl try-restart amastan-host-firewall.service", "stack restart"}
	if !reflect.DeepEqual(*calls, want) {
		t.Fatalf("calls %v, want %v (no unit restarted, enabled or started)", *calls, want)
	}
}

func TestW97AMissingShippedUnitSourceFailsBeforeTheReload(t *testing.T) {
	root, calls := w9RefreshRoot(t)
	w97LayUnitSources(t, root)
	if err := os.Remove(filepath.Join(root, "opt/amastan/packaging/image/files/amastan-ca-activated.path")); err != nil {
		t.Fatal(err)
	}
	if err := liveUpdateStackRestart(); err == nil || !strings.Contains(err.Error(), "amastan-ca-activated.path") {
		t.Fatalf("a missing unit source must fail the update: %v", err)
	}
	if len(*calls) != 0 {
		t.Fatalf("calls %v after a failed install, want none", *calls)
	}
}

func TestW97TheRefreshReportsTheUnitsItChangedAndWhenTheyApply(t *testing.T) {
	root, _ := w9RefreshRoot(t)
	// amastan-agent.service is already in place with the shipped bytes: not a change.
	agent := filepath.Join(root, "etc/systemd/system/amastan-agent.service")
	if err := os.MkdirAll(filepath.Dir(agent), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(agent, []byte("new packaging/image/files/amastan-agent.service\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := liveUpdateStackRestart(); err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, u := range refreshUnitsChanged() {
		got[u.Unit] = u.Applies
	}
	for unit, applies := range map[string]string{
		"amastan-stack.service":                          "now",
		"amastan-host-firewall.service":                  "now",
		"amastan-ca-activated.path":                      "next_start_or_reboot",
		"amastan-token-renew.service":                    "next_start_or_reboot",
		"docker.service.d/10-amastan-host-firewall.conf": "next_start_or_reboot",
		"amastan-stack.service.d/data-disk-mount.conf":   "next_start_or_reboot",
	} {
		if got[unit] != applies {
			t.Errorf("%s: applies %q, want %q (all: %v)", unit, got[unit], applies, got)
		}
	}
	if _, ok := got["amastan-agent.service"]; ok {
		t.Errorf("amastan-agent.service had the shipped bytes already: not a change (%v)", got)
	}
	for unit := range got {
		if unit == "amastan-stack-up" || unit == "amastan-grow-root" {
			t.Errorf("%s is a program, not a unit", unit)
		}
	}
}
