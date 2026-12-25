package main

// W9-SEC1 R5 (review A on f5ebd552, P1 and P2): the update ships the gated root scripts systemd runs
// from /usr/local/sbin (and /usr/lib/amastan), and the update restart installs each one where
// 01-install-amastan-host.sh puts it, 0755, so an updated box never keeps a pre-gate copy that
// runs with no amastan-priv scrub. amastan-selftest.service is installed to /etc/systemd/system
// (0644) like amastan-stack.service. A missing source fails before any reload or stack restart.
// tests/scripts/test_w9_sec1_env_overrides.py derives the list from the scripts that source the
// gate helper and checks it against the image install.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var w9sec1RootScripts = map[string][]string{
	"packaging/image/files/amastan-token-renew":     {"/usr/local/sbin/amastan-token-renew"},
	"packaging/image/files/amastan-ca-activated":    {"/usr/local/sbin/amastan-ca-activated"},
	"packaging/image/files/amastan-data-disk-boot":  {"/usr/local/sbin/amastan-data-disk-boot"},
	"packaging/image/files/amastan-data-disk-enrol": {"/usr/local/sbin/amastan-data-disk-enrol", "/usr/lib/amastan/amastan-data-disk-enrol"},
	"packaging/image/files/amastan-grow-later":      {"/usr/local/sbin/amastan-grow-later", "/usr/lib/amastan/amastan-grow-later"},
	"packaging/image/files/amastan-grow-root":       {"/usr/local/sbin/amastan-grow-root"},
}

const (
	w9sec1Selftest    = "packaging/image/files/amastan-selftest.service"
	w9sec1SelftestDst = "/etc/systemd/system/amastan-selftest.service"
)

func TestTheUpdateRestartReinstallsTheGatedRootScriptsAndTheSelftestUnit(t *testing.T) {
	root, _ := w9RefreshRoot(t)
	if err := liveUpdateStackRestart(); err != nil {
		t.Fatalf("update restart: %v", err)
	}
	check := func(src, dst string, mode os.FileMode) {
		p := filepath.Join(root, strings.TrimPrefix(dst, "/"))
		b, err := os.ReadFile(p)
		if err != nil || string(b) != "new "+src+"\n" {
			t.Fatalf("%s: %v %q", dst, err, b)
		}
		if st, _ := os.Stat(p); st.Mode().Perm() != mode {
			t.Fatalf("%s mode %v, want %v", dst, st.Mode().Perm(), mode)
		}
	}
	for src, dsts := range w9sec1RootScripts {
		for _, dst := range dsts {
			check(src, dst, 0o755)
		}
	}
	check(w9sec1Selftest, w9sec1SelftestDst, 0o644)
}

func TestAMissingGatedRootScriptOrSelftestUnitFailsBeforeAnyReloadOrRestart(t *testing.T) {
	srcs := []string{w9sec1Selftest}
	for src := range w9sec1RootScripts {
		srcs = append(srcs, src)
	}
	for _, src := range srcs {
		root, calls := w9RefreshRoot(t)
		if err := os.Remove(filepath.Join(root, "opt/amastan", src)); err != nil {
			t.Fatal(err)
		}
		if err := liveUpdateStackRestart(); err == nil {
			t.Fatalf("update restart without %s: no error", src)
		}
		if len(*calls) != 0 {
			t.Fatalf("without %s: %v", src, *calls)
		}
	}
}
