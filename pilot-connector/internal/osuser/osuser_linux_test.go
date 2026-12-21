//go:build linux

package osuser

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// W7-LINUX L1 parity rows 7 and 19: Windows reports the user of the console session and skips the
// service accounts (osuser_windows.go, WTS). On Linux it was always "" (gap probe P11). The Linux
// equivalent is logind: the active session of seat0, a "user" class session (not the greeter or a
// lock screen), not a system user. loginctl is faked: these tests never ask the real logind.

// fakeLogind answers `loginctl show-seat` / `show-session` with the properties logind exports
// (the D-Bus property names loginctl prints as Key=Value).
type fakeLogind struct {
	active   string            // seat0 ActiveSession
	seat     []string          // seat0 Sessions
	sessions map[string]string // id -> show-session output
	err      error
	calls    [][]string
}

func (f *fakeLogind) run(_ context.Context, args ...string) ([]byte, error) {
	f.calls = append(f.calls, append([]string(nil), args...))
	if f.err != nil {
		return nil, f.err
	}
	if len(args) >= 2 && args[0] == "show-seat" {
		if args[1] != "seat0" {
			return nil, errors.New("only seat0")
		}
		return []byte("ActiveSession=" + f.active + "\nSessions=" + strings.Join(f.seat, " ") + "\n"), nil
	}
	if len(args) >= 2 && args[0] == "show-session" {
		var blocks []string
		for _, a := range args[1:] {
			if strings.HasPrefix(a, "-") {
				continue
			}
			if out, ok := f.sessions[a]; ok {
				blocks = append(blocks, out)
			}
		}
		if len(blocks) == 0 {
			return nil, errors.New("No session")
		}
		return []byte(strings.Join(blocks, "\n")), nil
	}
	return nil, errors.New("unexpected loginctl " + strings.Join(args, " "))
}

func session(name, uid, class, typ, remote, state, seat string) string {
	return "Name=" + name + "\nUser=" + uid + "\nClass=" + class + "\nType=" + typ + "\nRemote=" + remote +
		"\nState=" + state + "\nSeat=" + seat + "\nActive=" + map[bool]string{true: "yes", false: "no"}[state == "active"] + "\n"
}

func useLogind(t *testing.T, f *fakeLogind, uidMinLine string) {
	t.Helper()
	oldRun, oldDefs := runLoginctl, loginDefsPath
	t.Cleanup(func() { runLoginctl, loginDefsPath = oldRun, oldDefs })
	runLoginctl = f.run
	defs := filepath.Join(t.TempDir(), "login.defs")
	if err := os.WriteFile(defs, []byte("# test\nUMASK 022\n"+uidMinLine+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	loginDefsPath = defs
}

func TestLinuxInteractiveIsTheActiveSeatUser(t *testing.T) {
	useLogind(t, &fakeLogind{
		active: "2", seat: []string{"c1", "2"},
		sessions: map[string]string{
			"c1": session("gdm", "120", "greeter", "wayland", "no", "online", "seat0"),
			"2":  session("alice", "1000", "user", "wayland", "no", "active", "seat0"),
		},
	}, "UID_MIN 1000")
	if got := Interactive(); got != "alice" {
		t.Fatalf("os_user=%q want alice (active seat0 session)", got)
	}
}

func TestLinuxInteractiveSkipsTheGreeter(t *testing.T) {
	useLogind(t, &fakeLogind{
		active: "c1", seat: []string{"c1"},
		sessions: map[string]string{"c1": session("gdm", "120", "greeter", "wayland", "no", "active", "seat0")},
	}, "UID_MIN 1000")
	if got := Interactive(); got != "" {
		t.Fatalf("the login screen is nobody signed in, got %q", got)
	}
}

func TestLinuxInteractiveSkipsALockScreenSession(t *testing.T) {
	useLogind(t, &fakeLogind{
		active: "9", seat: []string{"9"},
		sessions: map[string]string{"9": session("alice", "1000", "lock-screen", "wayland", "no", "active", "seat0")},
	}, "UID_MIN 1000")
	if got := Interactive(); got != "" {
		t.Fatalf("a lock-screen class session is not the user's session, got %q", got)
	}
}

func TestLinuxInteractiveSkipsSystemUsersAndRoot(t *testing.T) {
	for _, tc := range []struct{ name, uid string }{{"root", "0"}, {"backup", "34"}, {"svc", "999"}, {"nobody", "65534"}} {
		useLogind(t, &fakeLogind{
			active: "3", seat: []string{"3"},
			sessions: map[string]string{"3": session(tc.name, tc.uid, "user", "tty", "no", "active", "seat0")},
		}, "UID_MIN 1000")
		if got := Interactive(); got != "" {
			t.Fatalf("%s (uid %s) is a system account, got os_user=%q", tc.name, tc.uid, got)
		}
	}
}

func TestLinuxInteractiveFollowsUID_MIN(t *testing.T) {
	useLogind(t, &fakeLogind{
		active: "3", seat: []string{"3"},
		sessions: map[string]string{"3": session("carol", "1500", "user", "x11", "no", "active", "seat0")},
	}, "UID_MIN\t\t 2000")
	if got := Interactive(); got != "" {
		t.Fatalf("uid 1500 is below this PC's UID_MIN 2000, got %q", got)
	}
}

func TestLinuxInteractiveKeepsADirectoryUserName(t *testing.T) {
	useLogind(t, &fakeLogind{
		active: "4", seat: []string{"4"},
		sessions: map[string]string{"4": session("alice@corp.example", "1234567", "user", "wayland", "no", "active", "seat0")},
	}, "UID_MIN 1000")
	if got := Interactive(); got != "alice@corp.example" {
		t.Fatalf("an SSSD/AD user (large uid, qualified name) is a person: got %q", got)
	}
}

func TestLinuxInteractiveSkipsARemoteSession(t *testing.T) {
	useLogind(t, &fakeLogind{
		active: "5", seat: []string{"5"},
		sessions: map[string]string{"5": session("alice", "1000", "user", "x11", "yes", "active", "seat0")},
	}, "UID_MIN 1000")
	if got := Interactive(); got != "" {
		t.Fatalf("a remote session is not the console user, got %q", got)
	}
}

func TestLinuxInteractiveIsEmptyWithoutAnActiveSession(t *testing.T) {
	useLogind(t, &fakeLogind{active: "", seat: nil}, "UID_MIN 1000")
	if got := Interactive(); got != "" {
		t.Fatalf("nobody at the seat, got %q", got)
	}
}

func TestLinuxInteractiveIsEmptyWhenLogindCannotBeAsked(t *testing.T) {
	useLogind(t, &fakeLogind{err: errors.New("Failed to connect to bus")}, "UID_MIN 1000")
	if got := Interactive(); got != "" {
		t.Fatalf("no logind: report nobody, never a guess, got %q", got)
	}
}

func TestLinuxInteractiveNeverGuessesFromTheEnvironment(t *testing.T) {
	t.Setenv("USER", "mallory")
	t.Setenv("SUDO_USER", "mallory")
	t.Setenv("LOGNAME", "mallory")
	useLogind(t, &fakeLogind{active: ""}, "UID_MIN 1000")
	if got := Interactive(); got != "" {
		t.Fatalf("os_user must come from logind only, got %q", got)
	}
}

// LocalSessionUIDs: the Linux counterpart of the pipe's IU (interactive users) group, used to
// accept a session helper on the agent socket.
func TestLinuxLocalSessionUIDsAreTheSeatUsers(t *testing.T) {
	useLogind(t, &fakeLogind{
		active: "2", seat: []string{"c1", "2", "7", "8"},
		sessions: map[string]string{
			"c1": session("gdm", "120", "greeter", "wayland", "no", "online", "seat0"),
			"2":  session("alice", "1000", "user", "wayland", "no", "active", "seat0"),
			"7":  session("bob", "1001", "user", "x11", "no", "online", "seat0"), // switched away
			"8":  session("eve", "1002", "user", "x11", "no", "closing", "seat0"),
		},
	}, "UID_MIN 1000")
	got, err := LocalSessionUIDs()
	if err != nil {
		t.Fatal(err)
	}
	if !got[1000] || !got[1001] || got[120] || got[1002] || len(got) != 2 {
		t.Fatalf("seat users=%v want {1000,1001}: not the greeter, not a closing session", got)
	}
}

func TestLinuxLocalSessionUIDsFailWhenLogindCannotBeAsked(t *testing.T) {
	useLogind(t, &fakeLogind{err: errors.New("Failed to connect to bus")}, "UID_MIN 1000")
	if _, err := LocalSessionUIDs(); err == nil {
		t.Fatal("no logind must be an error, not an empty allow list that looks like an answer")
	}
}
