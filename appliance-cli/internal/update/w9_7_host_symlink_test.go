package update_test

// W9 item 7 rebase round, C (RULINGS (CTO) W9 ITEM 7 GROK ROUND, P3 host-file symlinks): the host
// record and the rollback's restore never follow a planted symlink, on the file or on a directory
// above it. The record opens each file once without following a link (no Lstat then ReadFile) and
// refuses a link or a symlinked parent; the restore refuses a symlinked parent before it writes or
// removes, and never writes through a link at the file (the file outside keeps its bytes).

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

const w97cSecret = "W97C-OUTSIDE do not read or write\n"

// w97cOutsideFile: a file outside the host trees (a planted link points at it).
func w97cOutsideFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "outside-secret")
	writeFile(t, p, w97cSecret)
	return p
}

// w97cOutsideDir: a directory outside the host trees holding name (a planted parent link points at
// it); name "" leaves it empty.
func w97cOutsideDir(t *testing.T, name string) string {
	t.Helper()
	d := filepath.Join(t.TempDir(), "outside-dir")
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	if name != "" {
		writeFile(t, filepath.Join(d, name), w97cSecret)
	}
	return d
}

// w97cRequireOutsideKept: the outside directory holds exactly what it held (name with its bytes, or
// nothing), so nothing was written, renamed or removed through the link.
func w97cRequireOutsideKept(t *testing.T, dir, name string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	want := []string{}
	if name != "" {
		want = []string{name}
	}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Errorf("the directory behind the link holds %v, want %v (nothing written or removed through it)", names, want)
	}
	if name != "" {
		if got := readText(t, filepath.Join(dir, name)); got != w97cSecret {
			t.Errorf("the file behind the link was written: %q", got)
		}
	}
}

// w97cRequireNoCopy: no file under the rollback point holds the outside bytes.
func w97cRequireNoCopy(t *testing.T) {
	t.Helper()
	_ = filepath.Walk(update.RollbackPointDir(), func(p string, fi os.FileInfo, err error) error {
		if err == nil && fi.Mode().IsRegular() {
			if b, _ := os.ReadFile(p); strings.Contains(string(b), "W97C-OUTSIDE") {
				t.Errorf("the record copied the file behind a link: %s", p)
			}
		}
		return nil
	})
}

func w97cPoint(t *testing.T) {
	t.Helper()
	if err := os.MkdirAll(update.RollbackPointDir(), 0o700); err != nil {
		t.Fatal(err)
	}
}

func w97cSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func TestW97CTheRecordRefusesASymlinkedHostFile(t *testing.T) {
	root := testRoot(t)
	w97cPoint(t)
	const host = "/etc/systemd/system/amastan-stack.service"
	w97cSymlink(t, w97cOutsideFile(t), filepath.Join(root, host))
	err := update.RecordHostFilesPrior([]string{host})
	if err == nil || !strings.Contains(err.Error(), host) {
		t.Fatalf("a host file that is a symlink must be refused, naming it: %v", err)
	}
	w97cRequireNoCopy(t)
}

func TestW97CTheRecordRefusesASymlinkedParent(t *testing.T) {
	for _, c := range []struct{ name, link, host, file string }{
		{"a drop-in directory", "etc/systemd/system/docker.service.d", "/etc/systemd/system/docker.service.d/10-amastan-host-firewall.conf", "10-amastan-host-firewall.conf"},
		{"a host tree", "etc/sysctl.d", "/etc/sysctl.d/99-amastan-hardening.conf", "99-amastan-hardening.conf"},
		{"a host tree, the file absent behind it", "etc/ssh/sshd_config.d", "/etc/ssh/sshd_config.d/40-amastan-hardening.conf", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			root := testRoot(t)
			w97cPoint(t)
			out := w97cOutsideDir(t, c.file)
			w97cSymlink(t, out, filepath.Join(root, c.link))
			err := update.RecordHostFilesPrior([]string{c.host})
			if err == nil || !strings.Contains(err.Error(), c.host) {
				t.Fatalf("a host file under a symlinked directory must be refused, naming it: %v", err)
			}
			w97cRequireNoCopy(t)
			w97cRequireOutsideKept(t, out, c.file)
		})
	}
}

// The restore: the real record (RecordHostFilesPrior) is taken by the fake restart, the host file
// changes, then a link is planted on the file or on its directory, and the restart fails.
func TestW97CTheRestoreNeverFollowsAPlantedSymlink(t *testing.T) {
	for _, c := range []struct {
		name    string
		host    string
		existed bool
		parent  bool   // the link is planted on the directory (else on the file)
		dir     string // the directory linked (parent)
	}{
		{"on a file that existed", "/etc/systemd/system/amastan-stack.service", true, false, ""},
		{"on a file the update added", "/etc/sysctl.d/99-amastan-hardening.conf", false, false, ""},
		{"on the directory of a file that existed", "/etc/systemd/system/docker.service.d/10-amastan-host-firewall.conf", true, true, "etc/systemd/system/docker.service.d"},
		{"on the directory of a file the update added", "/etc/sysctl.d/99-amastan-hardening.conf", false, true, "etc/sysctl.d"},
	} {
		t.Run(c.name, func(t *testing.T) {
			root := testRoot(t)
			deps := onN(t, root)
			seedLiveFiles(t, root)
			live := filepath.Join(root, strings.TrimPrefix(c.host, "/"))
			if err := os.MkdirAll(filepath.Dir(live), 0o755); err != nil {
				t.Fatal(err)
			}
			if c.existed {
				writeFile(t, live, "old host file\n")
			}
			base := filepath.Base(live)
			var outFile, outDir string
			if c.parent {
				outDir = w97cOutsideDir(t, base)
			} else {
				outFile = w97cOutsideFile(t)
			}
			restarts := 0
			deps.StackRestart = func() error {
				restarts++
				if restarts > 1 {
					return nil // the rollback's restart
				}
				if err := update.RecordHostFilesPrior([]string{c.host}); err != nil {
					return err
				}
				writeFile(t, live, "new host file\n")
				if c.parent {
					d := filepath.Join(root, c.dir)
					if err := os.Rename(d, d+".w97c-moved"); err != nil {
						return err
					}
					w97cSymlink(t, outDir, d)
				} else {
					if err := os.Remove(live); err != nil {
						return err
					}
					w97cSymlink(t, outFile, live)
				}
				return errors.New("W97C the stack did not come up")
			}
			task, err := update.Apply(update.ApplyOptions{BundleDir: configBundle(t, root), StartedBy: "test", Deps: deps})
			if err == nil || task == nil || task.State == "done" {
				t.Fatalf("a failed restart must fail the update: %v %+v", err, task)
			}
			if c.parent {
				w97cRequireOutsideKept(t, outDir, base)
				raw, _ := json.Marshal(task)
				if !strings.Contains(string(raw), c.host) {
					t.Errorf("a restore under a symlinked directory must be refused, naming the file: %s", raw)
				}
				return
			}
			if got := readText(t, outFile); got != w97cSecret {
				t.Errorf("the restore wrote through the link at %s: %q", c.host, got)
			}
		})
	}
}
