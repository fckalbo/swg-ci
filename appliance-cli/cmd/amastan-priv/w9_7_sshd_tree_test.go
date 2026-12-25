package main

// W9 item 7 rebase round, B (RULINGS (CTO) W9 ITEM 7 GROK ROUND, P2 sshd -t fidelity): sshd -t runs
// on a private copy of the tree as it will be after the install, never on the live main file
// (which Includes the live sshd_config.d again, so the OLD 40-amastan-hardening.conf was loaded).
//
//   - The main file is a copy of the box's /etc/ssh/sshd_config, every line kept in place, with each
//     Include argument that names /etc/ssh/sshd_config.d (absolute, or relative: sshd reads a
//     relative Include under /etc/ssh) rewritten to the same pattern in a private 0700 directory.
//   - That directory holds the new 40-amastan-hardening.conf and a copy of every other live entry
//     of sshd_config.d except the old 40-, under the same names, so any glob loads them in the
//     same order as sshd will after the install.
//   - Any other Include argument is kept as it is (the update does not change what it names).
//   - A main file with no Include of sshd_config.d (RULINGS (CTO) W9 ITEM 7 REBASE ROUND,
//     Q-B-NOINCLUDE): -t runs on the tree as it stands (the new file is not loaded), the 40- is
//     installed, and the update result carries the note sshd_hardening_not_included
//     (w9_7_sshd_note_test.go, build tag w97b_notes until the fix adds the note).
//   - Fail closed with a named reason (Q-B-UNHANDLED) on any form the check cannot make faithful:
//     sshd_config_missing (no main file), sshd_include_nested (an Include of sshd_config.d in a
//     file the main file includes, a drop-in among them), sshd_include_unfaithful (a glob in the
//     directory part, another path to the same directory, an unbalanced quote).
//   - Double-quoted arguments are handled (the quotes are stripped, the path rewritten).
//
// The fake sshd (w97FakeSSH, the fixture's) loads a main file as sshd does: the arguments of an
// Include line (keyword in any case, several per line, quotes stripped) are globbed in order,
// /etc/ssh/... is read under the test live root (as sshd on the box reads it) and a relative one
// under /etc/ssh. It logs every "W97B <mark>" line it loads, and each included file's directory
// (its mode and entries), and refuses a loaded line holding W97-INVALID as sshd -t refuses a bad
// option. A real sshd -t on this harness is a Lab G row; these tests prove the structure.

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const w97bOldBody = "W97B OLD-40\nPasswordAuthentication yes\n"

// w97bTree is the box's sshd tree before the update.
type w97bTree struct {
	main    string            // /etc/ssh/sshd_config ("" = none)
	dropIns map[string]string // /etc/ssh/sshd_config.d entries
	other   map[string]string // other files under /etc/ssh
}

// w97bLiveDropIns: the Ubuntu cloud drop-in, the old Amastan 40-, the break-glass 50- ending in a
// Match block, a late one, and a file that is not a .conf.
func w97bLiveDropIns(withOld40 bool) map[string]string {
	d := map[string]string{
		"10-w97-early.conf":          "W97B early\n",
		"50-amastan-breakglass.conf": "W97B breakglass\nMatch Group w97\n  W97B in-match\n",
		"99-w97-late.conf":           "W97B late\n",
		"README-w97":                 "W97B readme\n",
	}
	if withOld40 {
		d["40-amastan-hardening.conf"] = w97bOldBody
	}
	return d
}

func w97bLay(t *testing.T, root string, tree w97bTree) {
	t.Helper()
	ssh := filepath.Join(root, "etc/ssh")
	if err := os.MkdirAll(filepath.Join(ssh, "sshd_config.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	if tree.main != "" {
		if err := os.WriteFile(filepath.Join(ssh, "sshd_config"), []byte(tree.main), 0o644); err != nil {
			t.Fatal(err)
		}
	} else if err := os.Remove(filepath.Join(ssh, "sshd_config")); err != nil && !os.IsNotExist(err) {
		t.Fatal(err) // the fixture's
	}
	for name, body := range tree.dropIns {
		if err := os.WriteFile(filepath.Join(ssh, "sshd_config.d", name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range tree.other {
		if err := os.WriteFile(filepath.Join(ssh, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "opt/amastan", w97SSHDSrc), []byte("W97B NEW-40\nPasswordAuthentication no\n"), 0o640); err != nil {
		t.Fatal(err)
	}
}

// w97bLoad is what the fake sshd loaded: the marks in order, the file each came from, the main
// file's directory, and each included directory with its mode and entries.
type w97bLoad struct {
	marks   []string
	from    map[string]string // mark -> file
	mainDir string
	dirs    map[string]string // dir -> "mode entries"
	raw     string
}

func w97bRead(t *testing.T, log string) w97bLoad {
	t.Helper()
	raw := w97ReadLog(t, log)
	l := w97bLoad{from: map[string]string{}, dirs: map[string]string{}, raw: raw}
	for _, line := range strings.Split(raw, "\n") {
		f := strings.Fields(line)
		switch {
		case len(f) == 3 && f[0] == "load":
			l.marks = append(l.marks, f[2])
			l.from[f[2]] = f[1]
		case len(f) == 3 && f[0] == "main":
			l.mainDir = f[2]
		case len(f) >= 3 && f[0] == "dir":
			l.dirs[f[1]] = strings.Join(f[2:], " ")
		}
	}
	if !strings.Contains(raw, "sshd -t -f ") {
		t.Fatalf("sshd -t was not run:\n%s", raw)
	}
	return l
}

// w97bRequirePrivateDropIns: each drop-in mark was loaded from a private 0700 directory inside the
// check directory (never the live sshd_config.d), under its live name, and that directory holds the
// new 40- and no other 40-; everything is gone after the check.
func w97bRequirePrivateDropIns(t *testing.T, root string, l w97bLoad, names map[string]string) {
	t.Helper()
	live := filepath.Join(root, "etc/ssh/sshd_config.d")
	for mark, name := range names {
		file, ok := l.from[mark]
		if !ok {
			continue // the order check names a missing mark
		}
		dir := filepath.Dir(file)
		if dir == live || !strings.HasPrefix(dir, l.mainDir+string(os.PathSeparator)) && dir != l.mainDir {
			t.Errorf("%s was loaded from %s, want a private copy inside the check directory %s (never the live %s)", mark, file, l.mainDir, live)
		}
		if filepath.Base(file) != name {
			t.Errorf("%s was loaded from %s, want the live name %s (the order is the names')", mark, file, name)
		}
		if info := l.dirs[dir]; !strings.HasPrefix(info, "700 ") {
			t.Errorf("the private drop-in directory %s is %q, want mode 700", dir, info)
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Errorf("the private drop-in directory %s is left behind (%v)", dir, err)
		}
	}
	if _, err := os.Stat(l.mainDir); !os.IsNotExist(err) {
		t.Errorf("the private check directory %s is left behind (%v)", l.mainDir, err)
	}
	if strings.Contains(l.raw, "OLD-40") {
		t.Errorf("the old 40-amastan-hardening.conf was loaded during sshd -t:\n%s", l.raw)
	}
	if got, err := os.ReadFile(filepath.Join(live, "40-amastan-hardening.conf")); err == nil && strings.Contains(string(got), "OLD-40") {
		t.Errorf("the refresh passed sshd -t but did not install the new 40-: %q", got)
	}
}

var w97bDropInNames = map[string]string{
	"early":      "10-w97-early.conf",
	"NEW-40":     "40-amastan-hardening.conf",
	"breakglass": "50-amastan-breakglass.conf",
	"in-match":   "50-amastan-breakglass.conf",
	"late":       "99-w97-late.conf",
	"readme":     "README-w97",
}

// The Ubuntu default (Include /etc/ssh/sshd_config.d/*.conf) and the other Include forms: the tree
// loads the new 40-, never the old one, with the other drop-ins in their order and the main file's
// own lines where they are.
func TestW97BTheSSHDCheckLoadsThePostInstallTree(t *testing.T) {
	dropIns := []string{"early", "NEW-40", "breakglass", "in-match", "late"}
	around := func(mid ...string) []string {
		return append(append([]string{"main-a"}, mid...), "main-b")
	}
	for _, c := range []struct {
		name  string
		main  string
		old40 bool
		other map[string]string
		want  []string
	}{
		{"ubuntu default", "W97B main-a\nInclude /etc/ssh/sshd_config.d/*.conf\nW97B main-b\n", true, nil, around(dropIns...)},
		{"ubuntu default, the update adds the 40-", "W97B main-a\nInclude /etc/ssh/sshd_config.d/*.conf\nW97B main-b\n", false, nil, around(dropIns...)},
		{"relative to /etc/ssh", "W97B main-a\nInclude sshd_config.d/*.conf\nW97B main-b\n", true, nil, around(dropIns...)},
		{"double-quoted", "W97B main-a\nInclude \"/etc/ssh/sshd_config.d/*.conf\"\nW97B main-b\n", true, nil, around(dropIns...)},
		{"lower case, several on one line, another file kept", "W97B main-a\ninclude /etc/ssh/w97-other.conf /etc/ssh/sshd_config.d/*.conf\nW97B main-b\n", true,
			map[string]string{"w97-other.conf": "W97B other\n"}, around(append([]string{"other"}, dropIns...)...)},
		{"the 40- by name", "W97B main-a\nInclude /etc/ssh/sshd_config.d/40-amastan-hardening.conf\nW97B main-b\n", true, nil, around("NEW-40")},
		{"every entry of the directory", "W97B main-a\nInclude /etc/ssh/sshd_config.d/*\nW97B main-b\n", true, nil, around(append(dropIns, "readme")...)},
		{"indented, inside a Match block at the end", "W97B main-a\nW97B main-b\nMatch User w97\n    Include /etc/ssh/sshd_config.d/*.conf\n", true, nil,
			[]string{"main-a", "main-b", "early", "NEW-40", "breakglass", "in-match", "late"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			root, _, log := w97HardenRoot(t)
			w97bLay(t, root, w97bTree{main: c.main, dropIns: w97bLiveDropIns(c.old40), other: c.other})
			if err := liveUpdateStackRestart(); err != nil {
				t.Fatalf("update restart: %v", err)
			}
			l := w97bRead(t, log)
			if !reflect.DeepEqual(l.marks, c.want) {
				t.Fatalf("sshd -t loaded %v, want %v (the tree after the install)\n%s", l.marks, c.want, l.raw)
			}
			if c.other != nil && l.from["other"] != filepath.Join(root, "etc/ssh/w97-other.conf") {
				t.Errorf("an Include that does not name sshd_config.d is kept as it is: other loaded from %q", l.from["other"])
			}
			if l.from["main-a"] == filepath.Join(root, "etc/ssh/sshd_config") {
				t.Errorf("sshd -t read the live main file, want a private copy")
			}
			w97bRequirePrivateDropIns(t, root, l, w97bDropInNames)
			for _, name := range []string{"10-w97-early.conf", "50-amastan-breakglass.conf", "99-w97-late.conf", "README-w97"} {
				if got := w97ReadLog(t, filepath.Join(root, "etc/ssh/sshd_config.d", name)); got != w97bLiveDropIns(true)[name] {
					t.Errorf("the live %s changed: %q", name, got)
				}
			}
		})
	}
}

// An invalid new 40- is refused through the tree (not only as a first Include).
func TestW97BAnInvalidNewDropInIsRefusedThroughTheTree(t *testing.T) {
	root, calls, log := w97HardenRoot(t)
	w97bLay(t, root, w97bTree{main: "W97B main-a\nInclude /etc/ssh/sshd_config.d/*.conf\n", dropIns: w97bLiveDropIns(true)})
	if err := os.WriteFile(filepath.Join(root, "opt/amastan", w97SSHDSrc), []byte("W97B NEW-40\nW97-INVALID yes\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	err := liveUpdateStackRestart()
	if err == nil || !strings.Contains(err.Error(), "sshd -t") || !strings.Contains(err.Error(), "W97-INVALID") {
		t.Fatalf("an invalid new 40- must fail the refresh through the tree: %v\n%s", err, w97ReadLog(t, log))
	}
	if len(*calls) != 0 {
		t.Fatalf("calls %v after the refusal, want none", *calls)
	}
	if got := w97ReadLog(t, filepath.Join(root, "etc/ssh/sshd_config.d/40-amastan-hardening.conf")); got != w97bOldBody {
		t.Errorf("the live 40- changed although the check refused: %q", got)
	}
	l := w97bRead(t, log)
	if _, err := os.Stat(l.mainDir); !os.IsNotExist(err) {
		t.Errorf("the private check directory is left behind after a refusal (%v)", err)
	}
	if _, err := os.Stat(filepath.Join(root, "run/sshd")); !os.IsNotExist(err) {
		t.Errorf("/run/sshd must be removed after a refusal too (%v)", err)
	}
}

// A main file without an Include of sshd_config.d (Q-B-NOINCLUDE): -t runs on the tree as it
// stands (sshd does not read the new file there), and the 40- is installed all the same. The note
// sshd_hardening_not_included it gives the update result is in w9_7_sshd_note_test.go.
func TestW97BAMainFileWithoutTheDropInIncludeIsCheckedAsItStandsAndThe40IsInstalled(t *testing.T) {
	root, _, log := w97HardenRoot(t)
	w97bLay(t, root, w97bTree{main: "W97B main-a\nW97B main-b\n", dropIns: w97bLiveDropIns(true)})
	if err := liveUpdateStackRestart(); err != nil {
		t.Fatalf("update restart: %v", err)
	}
	l := w97bRead(t, log)
	if want := []string{"main-a", "main-b"}; !reflect.DeepEqual(l.marks, want) {
		t.Fatalf("sshd -t loaded %v, want %v (the main file as it stands: it reads no drop-in)\n%s", l.marks, want, l.raw)
	}
	if l.from["main-a"] == filepath.Join(root, "etc/ssh/sshd_config") {
		t.Errorf("sshd -t read the live main file, want a private copy")
	}
	if _, err := os.Stat(l.mainDir); !os.IsNotExist(err) {
		t.Errorf("the private check directory %s is left behind (%v)", l.mainDir, err)
	}
	if got := w97ReadLog(t, filepath.Join(root, "etc/ssh/sshd_config.d/40-amastan-hardening.conf")); !strings.Contains(got, "W97B NEW-40") {
		t.Errorf("the 40- must be installed although sshd_config does not include it: %q", got)
	}
}

// No main file: sshd cannot start on such a box; the check fails and nothing is installed.
func TestW97BNoMainFileFailsTheCheck(t *testing.T) {
	root, calls, _ := w97HardenRoot(t)
	w97bLay(t, root, w97bTree{dropIns: w97bLiveDropIns(true)})
	err := liveUpdateStackRestart()
	if err == nil || !strings.Contains(err.Error(), "sshd -t") || !strings.Contains(err.Error(), "sshd_config_missing") || !strings.Contains(err.Error(), "/etc/ssh/sshd_config") {
		t.Fatalf("no /etc/ssh/sshd_config must fail the check with sshd_config_missing, naming it: %v", err)
	}
	if len(*calls) != 0 {
		t.Fatalf("calls %v after the refusal, want none", *calls)
	}
	if got := w97ReadLog(t, filepath.Join(root, "etc/ssh/sshd_config.d/40-amastan-hardening.conf")); got != w97bOldBody {
		t.Errorf("the live 40- changed although the check failed: %q", got)
	}
	if _, err := os.Stat(filepath.Join(root, "etc/sysctl.d/99-amastan-hardening.conf")); !os.IsNotExist(err) {
		t.Errorf("the sysctl file was installed although the check failed (%v)", err)
	}
}

// Q-B-UNHANDLED: a form the check cannot make faithful fails closed with a named reason, before
// anything is installed.
func TestW97BAFormTheCheckCannotMakeFaithfulFailsClosed(t *testing.T) {
	for _, c := range []struct {
		name, main, reason, names string
		dropIns, other            map[string]string
		alias                     bool // /etc/ssh/w97-dropins is a link to sshd_config.d
	}{
		{name: "an Include of sshd_config.d in an included file",
			main:   "W97B main-a\nInclude /etc/ssh/w97-other.conf\n",
			other:  map[string]string{"w97-other.conf": "W97B other\nInclude /etc/ssh/sshd_config.d/*.conf\n"},
			reason: "sshd_include_nested", names: "/etc/ssh/w97-other.conf"},
		{name: "an Include of sshd_config.d in a drop-in",
			main: "W97B main-a\nInclude /etc/ssh/sshd_config.d/*.conf\n",
			dropIns: map[string]string{
				"10-w97-early.conf":         "W97B early\nInclude /etc/ssh/sshd_config.d/99-w97-late.conf\n",
				"40-amastan-hardening.conf": w97bOldBody, "99-w97-late.conf": "W97B late\n"},
			reason: "sshd_include_nested", names: "10-w97-early.conf"},
		{name: "a glob in the directory part",
			main:   "W97B main-a\nInclude /etc/ssh/sshd_config*/*.conf\n",
			reason: "sshd_include_unfaithful", names: "/etc/ssh/sshd_config*/*.conf"},
		{name: "another path to the same directory",
			main:   "W97B main-a\nInclude /etc/ssh/w97-dropins/*.conf\n",
			alias:  true,
			reason: "sshd_include_unfaithful", names: "/etc/ssh/w97-dropins/*.conf"},
		{name: "an unbalanced quote",
			main:   "W97B main-a\nInclude \"/etc/ssh/sshd_config.d/*.conf\n",
			reason: "sshd_include_unfaithful", names: "/etc/ssh/sshd_config.d/*.conf"},
	} {
		t.Run(c.name, func(t *testing.T) {
			root, calls, _ := w97HardenRoot(t)
			dropIns := c.dropIns
			if dropIns == nil {
				dropIns = w97bLiveDropIns(true)
			}
			w97bLay(t, root, w97bTree{main: c.main, dropIns: dropIns, other: c.other})
			if c.alias {
				if err := os.Symlink("sshd_config.d", filepath.Join(root, "etc/ssh/w97-dropins")); err != nil {
					t.Fatal(err)
				}
			}
			err := liveUpdateStackRestart()
			if err == nil || !strings.Contains(err.Error(), "sshd -t") || !strings.Contains(err.Error(), c.reason) || !strings.Contains(err.Error(), c.names) {
				t.Fatalf("the check must fail closed with %s, naming %s: %v", c.reason, c.names, err)
			}
			if len(*calls) != 0 {
				t.Errorf("calls %v after the refusal, want none", *calls)
			}
			if got := w97ReadLog(t, filepath.Join(root, "etc/ssh/sshd_config.d/40-amastan-hardening.conf")); got != w97bOldBody {
				t.Errorf("the live 40- changed although the check failed closed: %q", got)
			}
			if _, err := os.Stat(filepath.Join(root, "etc/sysctl.d/99-amastan-hardening.conf")); !os.IsNotExist(err) {
				t.Errorf("the sysctl file was installed although the check failed closed (%v)", err)
			}
		})
	}
}
