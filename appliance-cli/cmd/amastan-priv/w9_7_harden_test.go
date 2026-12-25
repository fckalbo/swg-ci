package main

// W9 item 7 round 3 (RULINGS (CTO) W9 ITEM 7 ROUND 3): the update's refresh also installs the two
// security files 04-harden-os.sh installs (sshd 40-amastan-hardening.conf, sysctl
// 99-amastan-hardening.conf), 0644, restarting nothing (next_start_or_reboot). The sshd file is
// checked first with `sshd -t` on the tree as it will be after the install, built in a private
// directory (sshd_check_tree.go, W9 item 7 rebase round B): a copy of the box's sshd_config whose
// Includes of sshd_config.d point at a private 0700 copy of that directory holding the new 40- and
// every other live drop-in but the old 40-; with a throwaway host key, and /run/sshd made only if
// it is missing; everything it made is removed. An invalid file fails the refresh before anything is
// installed. Before installing, the refresh records each host file's prior state in the rollback
// point; a rollback's restart installs nothing from the sources (the rollback restored the recorded
// host files) and only reloads systemd, try-restarts the host firewall and restarts the stack.
// sshd and ssh-keygen are fakes here (AMASTAN_SSHD_BIN / AMASTAN_SSH_KEYGEN_BIN, disposable marker
// only), so these tests build before the code exists.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

var w97Harden = map[string]string{
	"packaging/image/files/sshd_config.d-amastan-hardening.conf": "/etc/ssh/sshd_config.d/40-amastan-hardening.conf",
	"packaging/image/files/sysctl.d-99-amastan-hardening.conf":   "/etc/sysctl.d/99-amastan-hardening.conf",
}

const w97SSHDSrc = "packaging/image/files/sshd_config.d-amastan-hardening.conf"

func w97LayHardenSources(t *testing.T, root string) {
	t.Helper()
	for src := range w97Harden {
		p := filepath.Join(root, "opt/amastan", src)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("new "+src+"\n"), 0o640); err != nil {
			t.Fatal(err)
		}
	}
}

// w97FakeSSH installs a fake sshd and ssh-keygen. sshd logs what it was given (and whether the
// privilege separation directory and the key were there), then loads the main file as sshd does
// (W9 item 7 rebase round, B): the arguments of an Include line (keyword in any case, several per
// line, double quotes stripped) are globbed in order, /etc/ssh/... is read under the test live
// root (as sshd on the box reads it) and a relative one under /etc/ssh. It logs every "W97B <mark>"
// line it loads and each included file's directory (its mode and entries), and refuses a loaded
// line holding W97-INVALID, as sshd -t refuses a bad option.
func w97FakeSSH(t *testing.T, root string) (log string) {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	log = filepath.Join(bin, "ssh.log")
	privsep := filepath.Join(root, "run/sshd")
	sshd := `#!/bin/sh
LC_ALL=C
export LC_ALL
log='` + log + `'
root='` + root + `'
[ "$1" = -t ] && [ "$2" = -f ] && [ "$4" = -h ] && [ $# -eq 5 ] || { echo "sshd: bad args: $*" >&2; exit 2; }
main=$3
key=$5
{
  echo "sshd $*"
  [ -d '` + privsep + `' ] && echo "privsep present"
  [ -f "$key" ] && echo "key present"
  echo "dirmode $(stat -c %a "$(dirname "$main")")"
  echo "main $(stat -c %a "$(dirname "$main")") $(dirname "$main")"
} >>"$log"
set -f
load() {
  [ "$2" -le 8 ] || { echo "sshd: Include nested too deep" >&2; exit 1; }
  [ -f "$1" ] || { echo "sshd: $1: No such file or directory" >&2; exit 1; }
  while IFS= read -r line || [ -n "$line" ]; do
    trimmed=$(printf '%s' "$line" | sed 's/^[[:space:]]*//')
    case $trimmed in
    [Ii][Nn][Cc][Ll][Uu][Dd][Ee][[:space:]]*)
      for arg in $(printf '%s' "$trimmed" | sed 's/^[^[:space:]]*[[:space:]]*//'); do
        echo "include $arg" >>"$log"
        arg=${arg#\"}
        arg=${arg%\"}
        case $arg in
        /etc/ssh/*) pat=$root$arg ;;
        /*) pat=$arg ;;
        *) pat=$root/etc/ssh/$arg ;;
        esac
        set +f
        for f in $pat; do
          set -f
          [ -f "$f" ] || continue
          d=$(dirname "$f")
          echo "dir $d $(stat -c %a "$d") $(ls -A "$d" | tr '\n' ' ')" >>"$log"
          load "$f" $(($2 + 1))
        done
        set -f
      done
      ;;
    *W97-INVALID*)
      echo "$1: Bad configuration option: W97-INVALID" >&2
      exit 255
      ;;
    'W97B '*)
      echo "load $1 ${trimmed#W97B }" >>"$log"
      ;;
    esac
  done <"$1"
}
load "$main" 0
exit 0
`
	keygen := `#!/bin/sh
log='` + log + `'
echo "ssh-keygen $*" >>"$log"
out=""
while [ $# -gt 0 ]; do
  if [ "$1" = -f ]; then out=$2; shift; fi
  shift
done
[ -n "$out" ] || exit 2
echo "W97-FAKE-KEY" >"$out" && echo "W97-FAKE-PUB" >"$out.pub"
`
	for name, body := range map[string]string{"sshd": sshd, "ssh-keygen": keygen} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("AMASTAN_SSHD_BIN", filepath.Join(bin, "sshd"))
	t.Setenv("AMASTAN_SSH_KEYGEN_BIN", filepath.Join(bin, "ssh-keygen"))
	return log
}

// w97HardenRoot: the refresh test root with every shipped source laid and the ssh fakes.
func w97HardenRoot(t *testing.T) (root string, calls *[]string, log string) {
	t.Helper()
	root, calls = w9RefreshRoot(t)
	w97LayUnitSources(t, root)
	w97LayHardenSources(t, root)
	return root, calls, w97FakeSSH(t, root)
}

func w97ReadLog(t *testing.T, log string) string {
	t.Helper()
	b, err := os.ReadFile(log)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(b)
}

// w97SSHDMain is the main file sshd -t was given (from the fake's log).
func w97SSHDMain(t *testing.T, logText string) string {
	t.Helper()
	for _, line := range strings.Split(logText, "\n") {
		if strings.HasPrefix(line, "sshd -t -f ") {
			return strings.Fields(line)[3]
		}
	}
	t.Fatalf("sshd -t was not run:\n%s", logText)
	return ""
}

func TestW97TheRefreshInstallsTheSecurityFilesAndRestartsNothing(t *testing.T) {
	root, calls, _ := w97HardenRoot(t)
	if err := liveUpdateStackRestart(); err != nil {
		t.Fatalf("update restart: %v", err)
	}
	for src, dst := range w97Harden {
		p := filepath.Join(root, strings.TrimPrefix(dst, "/"))
		b, err := os.ReadFile(p)
		if err != nil || string(b) != "new "+src+"\n" {
			t.Errorf("%s not installed from %s: %v %q", dst, src, err, b)
			continue
		}
		if st, _ := os.Stat(p); st.Mode().Perm() != 0o644 {
			t.Errorf("%s mode %v, want 0644 (the image's)", dst, st.Mode().Perm())
		}
	}
	want := []string{"systemctl daemon-reload", "systemctl try-restart amastan-host-firewall.service", "stack restart"}
	if !reflect.DeepEqual(*calls, want) {
		t.Fatalf("calls %v, want %v (no sshd reload, no sysctl --system)", *calls, want)
	}
	got := map[string]update.UnitChange{}
	for _, u := range refreshUnitsChanged() {
		got[u.Path] = u
	}
	for _, c := range []struct{ path, unit string }{
		{"/etc/ssh/sshd_config.d/40-amastan-hardening.conf", "ssh.service"},
		{"/etc/sysctl.d/99-amastan-hardening.conf", "systemd-sysctl.service"},
	} {
		u, ok := got[c.path]
		if !ok || u.Unit != c.unit || u.Applies != update.UnitAppliesNextStartOrReboot {
			t.Errorf("units_changed for %s = %+v (present %v), want unit %s applies %s", c.path, u, ok, c.unit, update.UnitAppliesNextStartOrReboot)
		}
	}
}

func TestW97TheSSHDCheckRunsOnTheNewFileInAPrivateDirAndCleansUp(t *testing.T) {
	root, _, log := w97HardenRoot(t)
	if err := liveUpdateStackRestart(); err != nil {
		t.Fatalf("update restart: %v", err)
	}
	text := w97ReadLog(t, log)
	main := w97SSHDMain(t, text)
	for _, want := range []string{
		"ssh-keygen -q -t ed25519 -N  -C amastan-sshd-check -f ",
		"privsep present", "key present", "dirmode 700",
		// W9 item 7 rebase round, B (Q-B-ASSERT): the tree after the install. The box's Include of
		// sshd_config.d is rewritten to a private 0700 copy holding the new 40- (the fixture box
		// has no other drop-in).
		"include " + filepath.Join(filepath.Dir(main), "sshd_config.d") + "/*.conf\n",
		"dir " + filepath.Join(filepath.Dir(main), "sshd_config.d") + " 700 40-amastan-hardening.conf \n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the sshd check log lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "include /etc/ssh/sshd_config.d/") || strings.Contains(text, "dir "+filepath.Join(root, "etc/ssh/sshd_config.d")+" ") {
		t.Errorf("sshd -t must not read the live sshd_config.d (it holds the old 40-):\n%s", text)
	}
	if _, err := os.Stat(filepath.Dir(main)); !os.IsNotExist(err) {
		t.Errorf("the private check directory %s is left behind (%v)", filepath.Dir(main), err)
	}
	if _, err := os.Stat(filepath.Join(root, "run/sshd")); !os.IsNotExist(err) {
		t.Errorf("/run/sshd was missing and must be removed again (%v)", err)
	}
}

func TestW97TheSSHDCheckLeavesAnExistingRunSSHD(t *testing.T) {
	root, _, log := w97HardenRoot(t)
	privsep := filepath.Join(root, "run/sshd")
	if err := os.MkdirAll(privsep, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := liveUpdateStackRestart(); err != nil {
		t.Fatalf("update restart: %v", err)
	}
	if !strings.Contains(w97ReadLog(t, log), "privsep present") {
		t.Fatal("sshd -t did not run with the privilege separation directory")
	}
	if st, err := os.Stat(privsep); err != nil || !st.IsDir() {
		t.Fatalf("an existing /run/sshd must stay: %v", err)
	}
}

func TestW97AnInvalidSSHDFileFailsTheRefreshBeforeAnythingIsInstalled(t *testing.T) {
	root, calls, log := w97HardenRoot(t)
	if err := os.WriteFile(filepath.Join(root, "opt/amastan", w97SSHDSrc), []byte("W97-INVALID yes\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	err := liveUpdateStackRestart()
	if err == nil || !strings.Contains(err.Error(), "sshd -t") || !strings.Contains(err.Error(), "W97-INVALID") {
		t.Fatalf("an invalid sshd file must fail the update, naming sshd -t and its message: %v", err)
	}
	if len(*calls) != 0 {
		t.Fatalf("calls %v after the failed check, want none", *calls)
	}
	for _, dst := range []string{
		"/etc/ssh/sshd_config.d/40-amastan-hardening.conf", "/etc/sysctl.d/99-amastan-hardening.conf",
		"/etc/systemd/system/amastan-agent.service", "/usr/local/sbin/amastan-stack-up",
	} {
		if _, err := os.Stat(filepath.Join(root, strings.TrimPrefix(dst, "/"))); !os.IsNotExist(err) {
			t.Errorf("%s was installed although the sshd check failed (%v)", dst, err)
		}
	}
	main := w97SSHDMain(t, w97ReadLog(t, log))
	if _, err := os.Stat(filepath.Dir(main)); !os.IsNotExist(err) {
		t.Errorf("the private check directory is left behind after a refusal (%v)", err)
	}
	if _, err := os.Stat(filepath.Join(root, "run/sshd")); !os.IsNotExist(err) {
		t.Errorf("/run/sshd must be removed after a refusal too (%v)", err)
	}
}

// w97HostRecord is the record the refresh writes in the rollback point: host-files/host.json and,
// for each file that existed, its bytes at host-files/<index>.
type w97HostRecord struct {
	Format int `json:"format"`
	Files  []struct {
		Path    string `json:"path"`
		Existed bool   `json:"existed"`
		Mode    string `json:"mode"`
		UID     int    `json:"uid"`
		GID     int    `json:"gid"`
		Size    int64  `json:"size"`
		SHA256  string `json:"sha256"`
	} `json:"files"`
}

func TestW97TheRefreshRecordsEachHostFilesPriorStateInTheRollbackPoint(t *testing.T) {
	root, _, _ := w97HardenRoot(t)
	if err := os.MkdirAll(update.RollbackPointDir(), 0o700); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(root, "etc/systemd/system/amastan-stack.service")
	if err := os.MkdirAll(filepath.Dir(old), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(old, []byte("old stack unit\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := liveUpdateStackRestart(); err != nil {
		t.Fatalf("update restart: %v", err)
	}
	dir := filepath.Join(update.RollbackPointDir(), "host-files")
	raw, err := os.ReadFile(filepath.Join(dir, "host.json"))
	if err != nil {
		t.Fatalf("the refresh must record the host files' prior state in the rollback point: %v", err)
	}
	var rec w97HostRecord
	if err := json.Unmarshal(raw, &rec); err != nil || rec.Format != 1 {
		t.Fatalf("host.json: %v (format %d): %s", err, rec.Format, raw)
	}
	seen := map[string]int{}
	for i, f := range rec.Files {
		seen[f.Path]++
		switch f.Path {
		case "/etc/systemd/system/amastan-stack.service":
			sum := sha256.Sum256([]byte("old stack unit\n"))
			b, err := os.ReadFile(filepath.Join(dir, strconv.Itoa(i)))
			if !f.Existed || f.Mode != "0600" || f.SHA256 != hex.EncodeToString(sum[:]) || err != nil || string(b) != "old stack unit\n" {
				t.Errorf("the existing stack unit's prior state %+v (bytes %q, %v)", f, b, err)
			}
		case "/etc/ssh/sshd_config.d/40-amastan-hardening.conf":
			if f.Existed {
				t.Errorf("the hardening drop-in did not exist before: %+v", f)
			}
		}
	}
	for _, dst := range append([]string{"/usr/local/sbin/amastan-stack-up"}, w97Harden["packaging/image/files/sysctl.d-99-amastan-hardening.conf"]) {
		if seen[dst] != 1 {
			t.Errorf("%s recorded %d times, want once", dst, seen[dst])
		}
	}
	if st, err := os.Stat(dir); err != nil || st.Mode().Perm() != 0o700 {
		t.Errorf("host-files must be root-only 0700: %v", err)
	}
}

func TestW97ARollbackRestartInstallsNothingFromTheSources(t *testing.T) {
	root, calls, log := w97HardenRoot(t)
	if err := update.SaveState(&update.State{Phase: update.PhaseRollingBack}); err != nil {
		t.Fatal(err)
	}
	// A source the rollback removed (the update had added it): the rollback restart does not need it.
	if err := os.Remove(filepath.Join(root, "opt/amastan/packaging/image/files/amastan-ca-activated.path")); err != nil {
		t.Fatal(err)
	}
	if err := liveUpdateStackRestart(); err != nil {
		t.Fatalf("a rollback's restart must not need the sources the rollback removed: %v", err)
	}
	want := []string{"systemctl daemon-reload", "systemctl try-restart amastan-host-firewall.service", "stack restart"}
	if !reflect.DeepEqual(*calls, want) {
		t.Fatalf("calls %v, want %v", *calls, want)
	}
	for _, dst := range []string{"/usr/local/sbin/amastan-stack-up", "/etc/ssh/sshd_config.d/40-amastan-hardening.conf", "/etc/systemd/system/amastan-agent.service"} {
		if _, err := os.Stat(filepath.Join(root, strings.TrimPrefix(dst, "/"))); !os.IsNotExist(err) {
			t.Errorf("a rollback's restart installed %s from the sources (%v)", dst, err)
		}
	}
	if strings.Contains(w97ReadLog(t, log), "sshd -t") {
		t.Error("a rollback's restart checks no new sshd file")
	}
}
