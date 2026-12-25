package main

// W9 item 7 rebase round, B (RULINGS (CTO) W9 ITEM 7 REBASE ROUND, Q-B-NOINCLUDE): when the box's
// sshd_config does not include sshd_config.d, the 40- is installed and the update result carries
// the note sshd_hardening_not_included (sshd will not read the hardening file there).

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

const w97bNote = "sshd_hardening_not_included"

func w97bHasNote(notes []string) bool {
	for _, n := range notes {
		if n == w97bNote {
			return true
		}
	}
	return false
}

func TestW97BTheRefreshNotesASSHDConfigThatDoesNotIncludeTheDropIns(t *testing.T) {
	for _, c := range []struct {
		name, main string
		same40     bool // the live 40- already holds the new bytes
		want       bool
	}{
		{"no Include of sshd_config.d", "W97B main-a\n", false, true},
		{"no Include, the 40- unchanged", "W97B main-a\n", true, true},
		{"the Ubuntu default", "Include /etc/ssh/sshd_config.d/*.conf\n", false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			root, _, _ := w97HardenRoot(t)
			w97bLay(t, root, w97bTree{main: c.main, dropIns: w97bLiveDropIns(true)})
			if c.same40 {
				src, err := os.ReadFile(filepath.Join(root, "opt/amastan", w97SSHDSrc))
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(root, "etc/ssh/sshd_config.d/40-amastan-hardening.conf"), src, 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if err := liveUpdateStackRestart(); err != nil {
				t.Fatalf("update restart: %v", err)
			}
			if got := w97bHasNote(refreshNotes()); got != c.want {
				t.Fatalf("refreshNotes() = %v, want %s present = %v", refreshNotes(), w97bNote, c.want)
			}
		})
	}
}

// The note reaches the update result (a real Apply, the real refresh, a healthy update).
func TestW97BTheUpdateResultCarriesTheNote(t *testing.T) {
	root, _, _ := w97HardenRoot(t)
	w97fUpdateRoot(t, root)
	w97bLay(t, root, w97bTree{main: "W97B main-a\n", dropIns: w97bLiveDropIns(true)})
	deps := w97fDeps(t)
	deps.Notes = refreshNotes
	task, err := update.Apply(update.ApplyOptions{BundleDir: w97fBundle(t, root), StartedBy: "test", Deps: deps})
	if err != nil || task == nil || task.State != "done" {
		t.Fatalf("apply: %v %+v", err, task)
	}
	raw, _ := json.Marshal(task.Result)
	var res struct {
		Notes []string `json:"notes"`
	}
	if err := json.Unmarshal(raw, &res); err != nil || !w97bHasNote(res.Notes) {
		t.Fatalf("the update result must carry the note %s: %v %s", w97bNote, err, raw)
	}
}
