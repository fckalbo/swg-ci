package main

// W9 item 7 rebase round, C (RULINGS (CTO) W9 ITEM 7 GROK ROUND, P3 host-file symlinks): the
// refresh's install never follows a planted symlink. A source under the install root is opened
// once without following a link, on the file or on a directory above it (no Lstat then ReadFile);
// a host destination under a symlinked directory is refused before anything is written there; a
// link at the destination file is replaced, never written through. No rollback point here, so the
// record (internal/update, its own tests) records nothing and the install is what runs.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const w97cSecret = "W97C-OUTSIDE do not read or write\n"

// w97cRoot: the refresh root with a box sshd_config (the Ubuntu default), so the sshd check reads a
// real tree.
func w97cRoot(t *testing.T) (root string, calls *[]string) {
	t.Helper()
	root, calls, _ = w97HardenRoot(t)
	p := filepath.Join(root, "etc/ssh/sshd_config")
	if err := os.MkdirAll(filepath.Join(filepath.Dir(p), "sshd_config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("Include /etc/ssh/sshd_config.d/*.conf\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return root, calls
}

func w97cLink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

// w97cSnapshot: every entry of dir with its mode and bytes.
func w97cSnapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, e := range ents {
		p := filepath.Join(dir, e.Name())
		st, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := os.ReadFile(p)
		out[e.Name()] = st.Mode().String() + " " + string(b)
	}
	return out
}

// w97cNoHostFileHolds: no file under the host trees holds the outside bytes.
func w97cNoHostFileHolds(t *testing.T, root string) {
	t.Helper()
	for _, tree := range []string{"etc/systemd/system", "etc/ssh/sshd_config.d", "etc/sysctl.d", "usr/local/sbin", "usr/lib/amastan"} {
		_ = filepath.Walk(filepath.Join(root, tree), func(p string, fi os.FileInfo, err error) error {
			if err == nil && fi.Mode().IsRegular() {
				if b, _ := os.ReadFile(p); strings.Contains(string(b), "W97C-OUTSIDE") {
					t.Errorf("the refresh installed bytes read through a link: %s", p)
				}
			}
			return nil
		})
	}
}

func TestW97CTheInstallRefusesASymlinkedDestinationDirectory(t *testing.T) {
	for _, c := range []struct{ name, link, host string }{
		{"a drop-in directory", "etc/systemd/system/docker.service.d", "/etc/systemd/system/docker.service.d/10-amastan-host-firewall.conf"},
		{"a host tree", "usr/lib/amastan", "/usr/lib/amastan/amastan-grow-later"},
	} {
		t.Run(c.name, func(t *testing.T) {
			root, calls := w97cRoot(t)
			out := filepath.Join(t.TempDir(), "outside-dir")
			if err := os.MkdirAll(out, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(out, filepath.Base(c.host)), []byte(w97cSecret), 0o644); err != nil {
				t.Fatal(err)
			}
			before := w97cSnapshot(t, out)
			w97cLink(t, out, filepath.Join(root, c.link))
			err := liveUpdateStackRestart()
			if err == nil || !strings.Contains(err.Error(), c.host) {
				t.Fatalf("a destination under a symlinked directory must fail the refresh, naming it: %v", err)
			}
			if after := w97cSnapshot(t, out); !mapsEqual(before, after) {
				t.Errorf("the refresh wrote through the link %s: before %v after %v", c.link, before, after)
			}
			if len(*calls) != 0 {
				t.Errorf("calls %v after the refusal, want none", *calls)
			}
		})
	}
}

func TestW97CTheInstallReplacesALinkAtTheDestinationNeverWritesThroughIt(t *testing.T) {
	root, _ := w97cRoot(t)
	outside := filepath.Join(t.TempDir(), "outside-secret")
	if err := os.WriteFile(outside, []byte(w97cSecret), 0o600); err != nil {
		t.Fatal(err)
	}
	w97cLink(t, outside, filepath.Join(root, "etc/systemd/system/amastan-agent.service"))
	_ = liveUpdateStackRestart() // refused or replaced: either way the file behind the link is kept
	if b, err := os.ReadFile(outside); err != nil || string(b) != w97cSecret {
		t.Errorf("the refresh wrote through the link at amastan-agent.service: %q %v", b, err)
	}
	if st, err := os.Stat(outside); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("the refresh changed the mode of the file behind the link: %v %v", st, err)
	}
}

func TestW97CTheInstallRefusesASymlinkedSourceFile(t *testing.T) {
	root, calls := w97cRoot(t)
	outside := filepath.Join(t.TempDir(), "outside-secret")
	if err := os.WriteFile(outside, []byte(w97cSecret), 0o600); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(root, "opt/amastan/packaging/image/files/amastan-agent.service")
	if err := os.Remove(src); err != nil {
		t.Fatal(err)
	}
	w97cLink(t, outside, src)
	err := liveUpdateStackRestart()
	if err == nil || !strings.Contains(err.Error(), "amastan-agent.service") {
		t.Fatalf("a source that is a symlink must fail the refresh, naming it: %v", err)
	}
	w97cNoHostFileHolds(t, root)
	if len(*calls) != 0 {
		t.Errorf("calls %v after the refusal, want none", *calls)
	}
}

func TestW97CTheInstallRefusesASymlinkedSourceDirectory(t *testing.T) {
	root, calls := w97cRoot(t)
	dir := filepath.Join(root, "opt/amastan/packaging/host/firewall")
	out := filepath.Join(t.TempDir(), "outside-firewall")
	if err := os.MkdirAll(out, 0o755); err != nil {
		t.Fatal(err)
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents { // every shipped source, with other bytes, behind the link
		if err := os.WriteFile(filepath.Join(out, e.Name()), []byte(w97cSecret), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	before := w97cSnapshot(t, out)
	if err := os.Rename(dir, dir+".w97c-moved"); err != nil {
		t.Fatal(err)
	}
	w97cLink(t, out, dir)
	err = liveUpdateStackRestart()
	if err == nil || !strings.Contains(err.Error(), "packaging/host/firewall") {
		t.Fatalf("a source under a symlinked directory must fail the refresh, naming it: %v", err)
	}
	w97cNoHostFileHolds(t, root)
	if after := w97cSnapshot(t, out); !mapsEqual(before, after) {
		t.Errorf("the refresh changed the files behind the link (a chmod through it): before %v after %v", before, after)
	}
	if len(*calls) != 0 {
		t.Errorf("calls %v after the refusal, want none", *calls)
	}
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}
