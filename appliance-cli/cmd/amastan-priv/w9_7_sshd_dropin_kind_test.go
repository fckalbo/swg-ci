package main

// W9 item 7 delta round (grok delta review of dd076d0c7, P2; RULING (CTO)): every live entry of
// sshd_config.d but the old 40- is copied into the check tree only if it is a regular file, read
// without following a link. A symlink (to the old 40- or to any other regular file), a directory, a
// fifo or any other kind fails closed with sshd_include_unfaithful, naming the entry, before
// anything is installed or recorded. Before this round the entry was read through os.Stat: a link
// 50-alias.conf -> 40-amastan-hardening.conf was inlined with the OLD 40- (sshd -t loaded new@40
// plus old@50, while sshd after the install loads new@40 plus new@50), and a non-regular entry was
// dropped silently.

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

func TestW97BADropInThatIsNotARegularFileFailsClosed(t *testing.T) {
	for _, c := range []struct {
		name, entry string
		plant       func(t *testing.T, dropDir string)
		kind        os.FileMode // the entry's type, which must survive the refusal
	}{
		{name: "a symlink to the old 40-", entry: "50-alias.conf",
			plant: func(t *testing.T, d string) {
				if err := os.Symlink("40-amastan-hardening.conf", filepath.Join(d, "50-alias.conf")); err != nil {
					t.Fatal(err)
				}
			}, kind: os.ModeSymlink},
		{name: "a symlink to another regular file", entry: "60-w97-elsewhere.conf",
			plant: func(t *testing.T, d string) {
				if err := os.Symlink("../w97-elsewhere.conf", filepath.Join(d, "60-w97-elsewhere.conf")); err != nil {
					t.Fatal(err)
				}
			}, kind: os.ModeSymlink},
		{name: "a directory", entry: "70-w97-dir.conf",
			plant: func(t *testing.T, d string) {
				if err := os.Mkdir(filepath.Join(d, "70-w97-dir.conf"), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(d, "70-w97-dir.conf", "inner"), []byte("W97B inner\n"), 0o644); err != nil {
					t.Fatal(err)
				}
			}, kind: os.ModeDir},
		{name: "a fifo", entry: "80-w97-fifo.conf",
			plant: func(t *testing.T, d string) {
				if err := syscall.Mkfifo(filepath.Join(d, "80-w97-fifo.conf"), 0o644); err != nil {
					t.Fatal(err)
				}
			}, kind: os.ModeNamedPipe},
	} {
		t.Run(c.name, func(t *testing.T) {
			root, calls, log := w97HardenRoot(t)
			w97bLay(t, root, w97bTree{
				main:    "W97B main-a\nInclude /etc/ssh/sshd_config.d/*.conf\n",
				dropIns: w97bLiveDropIns(true),
				other:   map[string]string{"w97-elsewhere.conf": "W97B elsewhere\n"},
			})
			drop := filepath.Join(root, "etc/ssh/sshd_config.d")
			c.plant(t, drop)
			// A rollback point, as during an apply: the refresh would record host.json in it.
			if err := os.MkdirAll(update.RollbackPointDir(), 0o700); err != nil {
				t.Fatal(err)
			}

			err := liveUpdateStackRestart()
			if err == nil || !strings.Contains(err.Error(), "sshd -t") || !strings.Contains(err.Error(), "sshd_include_unfaithful") || !strings.Contains(err.Error(), c.entry) {
				t.Fatalf("the check must fail closed with sshd_include_unfaithful, naming %s: %v", c.entry, err)
			}
			if got := w97ReadLog(t, log); strings.Contains(got, "sshd -t") {
				t.Errorf("sshd -t ran although the tree cannot be copied faithfully:\n%s", got)
			}
			if len(*calls) != 0 {
				t.Errorf("calls %v after the refusal, want none", *calls)
			}
			if got := w97ReadLog(t, filepath.Join(drop, "40-amastan-hardening.conf")); got != w97bOldBody {
				t.Errorf("the live 40- changed although the check failed closed: %q", got)
			}
			if _, err := os.Stat(filepath.Join(root, "etc/sysctl.d/99-amastan-hardening.conf")); !os.IsNotExist(err) {
				t.Errorf("the sysctl file was installed although the check failed closed (%v)", err)
			}
			if _, err := os.Lstat(filepath.Join(update.RollbackPointDir(), "host-files")); !os.IsNotExist(err) {
				t.Errorf("host files were recorded in the rollback point although the check failed closed (%v)", err)
			}
			st, err := os.Lstat(filepath.Join(drop, c.entry))
			if err != nil || st.Mode().Type() != c.kind {
				t.Errorf("the live %s changed (%v, %v), want it left as it was", c.entry, st, err)
			}
		})
	}
}
