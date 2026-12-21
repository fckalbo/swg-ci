//go:build linux

package osuser

import (
	"errors"
	"testing"
)

// W7-LINUX L4: the service hands an RBI open to the person at the screen: the uid of the active
// seat0 user session (the one Interactive names), never a greeter, a remote or a system session.
func TestLinuxActiveSessionUIDIsThePersonAtTheScreen(t *testing.T) {
	useLogind(t, &fakeLogind{active: "2", seat: []string{"c1", "2"}, sessions: map[string]string{
		"c1": session("gdm", "120", "greeter", "wayland", "no", "online", "seat0"),
		"2":  session("alice", "1001", "user", "wayland", "no", "active", "seat0"),
	}}, "UID_MIN 1000")
	if uid, ok, err := ActiveSessionUID(); err != nil || !ok || uid != 1001 {
		t.Fatalf("got %d %v %v, want 1001", uid, ok, err)
	}
	useLogind(t, &fakeLogind{active: "c1", seat: []string{"c1"}, sessions: map[string]string{
		"c1": session("gdm", "120", "greeter", "wayland", "no", "active", "seat0"),
	}}, "UID_MIN 1000")
	if _, ok, err := ActiveSessionUID(); err != nil || ok {
		t.Fatalf("greeter: ok=%v err=%v", ok, err)
	}
	useLogind(t, &fakeLogind{active: "", seat: nil}, "UID_MIN 1000")
	if _, ok, err := ActiveSessionUID(); err != nil || ok {
		t.Fatalf("nobody: ok=%v err=%v", ok, err)
	}
	useLogind(t, &fakeLogind{err: errors.New("logind down")}, "UID_MIN 1000")
	if _, ok, err := ActiveSessionUID(); err == nil || ok {
		t.Fatalf("logind down must be an error, not nobody: ok=%v err=%v", ok, err)
	}
}
