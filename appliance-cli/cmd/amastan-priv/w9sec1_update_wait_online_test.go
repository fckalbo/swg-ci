package main

// W9-SEC1 R4: the update ships packaging/host/firewall/amastan-wait-online (its environment reads
// are gated since W9-SEC1 round 1). It runs in place as systemd-networkd-wait-online's ExecStart
// (systemd-networkd-wait-online.service.d-90-amastan.conf), so the update restart makes it
// executable again after the update wrote it 0640, as 01-install-amastan-host.sh does.

import (
	"os"
	"path/filepath"
	"testing"
)

const w9sec1WaitOnline = "packaging/host/firewall/amastan-wait-online"

func TestTheUpdateRestartMakesTheShippedWaitOnlineExecutable(t *testing.T) {
	root, _ := w9RefreshRoot(t)
	p := filepath.Join(root, "opt/amastan", w9sec1WaitOnline)
	if err := liveUpdateStackRestart(); err != nil {
		t.Fatalf("update restart: %v", err)
	}
	st, err := os.Stat(p)
	if err != nil || st.Mode().Perm() != 0o755 {
		t.Fatalf("%s: %v, want 0755", w9sec1WaitOnline, err)
	}
}

func TestAMissingShippedWaitOnlineFailsTheUpdateRestart(t *testing.T) {
	root, calls := w9RefreshRoot(t)
	if err := os.Remove(filepath.Join(root, "opt/amastan", w9sec1WaitOnline)); err != nil {
		t.Fatal(err)
	}
	if err := liveUpdateStackRestart(); err == nil {
		t.Fatal("update restart without amastan-wait-online: no error")
	}
	for _, c := range *calls {
		if c == "stack restart" {
			t.Fatalf("the stack restarted: %v", *calls)
		}
	}
}
