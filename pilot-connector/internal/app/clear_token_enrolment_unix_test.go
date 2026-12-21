//go:build !windows

package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// W6F-INSTALL-R6: on a platform with no token protector (Linux: no DPAPI) round 5 never took an
// enrolment, because the CLI can only write the device token in clear there. Now a clear token is
// taken only from a state.json that is a regular file (no symlink) owned by the service user (root
// when installed) with mode 0600, in a 0700 directory owned by that user. Anything else is an error
// that names the file. With a protector (Windows) the round-5 rule is unchanged (other tests).

// Since the merge with programme/r1.1.0 Linux has a protector (systemd-creds or the key file), so
// there the waiting service follows the protected-token rule (waiting_service_linux_test.go). The
// no-protector path below stays for a platform that truly has none; these tests build such a store.
//
// clearState writes doc as state.json in a fresh state folder, with the given modes, no protector.
func clearState(t *testing.T, doc map[string]any, dirMode, fileMode os.FileMode) *App {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("PILOT_STATE_DIR", dir)
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(state.Path(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(state.Path(), fileMode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, dirMode); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	// A platform with no token protector, set on the store itself (Linux has one since the merge
	// with the release line: protect_linux.go). Not a build tag, not a production switch.
	store := identity.NewStore()
	store.ProtectToken, store.UnprotectToken = nil, nil
	a := &App{Store: store}
	if a.Store.UnprotectToken != nil {
		t.Fatal("test: a token protector is set")
	}
	return a
}

var clearEnrolment = map[string]any{"device_id": "dev-1", "device_token": "tok", "server": "http://192.0.2.10:8010"}

func TestClearTokenTakenFromARootOnlyStateFile(t *testing.T) {
	a := clearState(t, clearEnrolment, 0o700, 0o600)
	ok, err := a.enrolmentOnDisk()
	if err != nil || !ok {
		t.Fatalf("regular 0600 state.json of the service user in its 0700 folder: taken=%v err=%v, want taken", ok, err)
	}
}

func TestClearTokenNotEnrolledYetIsNoError(t *testing.T) {
	// The install leaves state.json without a token: still "not enrolled yet", whatever its mode.
	a := clearState(t, map[string]any{"ca_cert_path": "/x/ca.crt"}, 0o755, 0o644)
	if ok, err := a.enrolmentOnDisk(); ok || err != nil {
		t.Fatalf("no token yet: taken=%v err=%v, want not taken and no error", ok, err)
	}
}

// refused wants (false, an error that names state.json).
func refused(t *testing.T, a *App, what string) {
	t.Helper()
	ok, err := a.enrolmentOnDisk()
	if ok || err == nil || !strings.Contains(err.Error(), state.Path()) {
		t.Fatalf("%s: taken=%v err=%v, want refused with an error naming %s", what, ok, err, state.Path())
	}
}

func TestClearTokenRefusedFileModes(t *testing.T) {
	for _, m := range []os.FileMode{0o644, 0o640, 0o604, 0o660, 0o400, 0o700} {
		refused(t, clearState(t, clearEnrolment, 0o700, m), "state.json mode "+m.String())
	}
}

func TestClearTokenRefusedFolderModes(t *testing.T) {
	for _, m := range []os.FileMode{0o755, 0o750, 0o705, 0o770} {
		refused(t, clearState(t, clearEnrolment, m, 0o600), "state folder mode "+m.String())
	}
}

func TestClearTokenRefusedSymlinkStateFile(t *testing.T) {
	a := clearState(t, clearEnrolment, 0o700, 0o600)
	real := filepath.Join(state.Dir(), "real.json")
	if err := os.Rename(state.Path(), real); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, state.Path()); err != nil {
		t.Fatal(err)
	}
	refused(t, a, "state.json is a symlink")
}

func TestClearTokenRefusedSymlinkStateFolder(t *testing.T) {
	a := clearState(t, clearEnrolment, 0o700, 0o600)
	link := filepath.Join(t.TempDir(), "state-link")
	if err := os.Symlink(state.Dir(), link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PILOT_STATE_DIR", link)
	refused(t, a, "the state folder is a symlink")
}

// Ownership cannot be changed without root here: the owner rule is checked on the file information.
type fakeInfo struct {
	mode os.FileMode
	uid  uint32
}

func (f fakeInfo) Name() string       { return "x" }
func (f fakeInfo) Size() int64        { return 0 }
func (f fakeInfo) Mode() os.FileMode  { return f.mode }
func (f fakeInfo) ModTime() time.Time { return time.Time{} }
func (f fakeInfo) IsDir() bool        { return f.mode.IsDir() }
func (f fakeInfo) Sys() any           { return &syscall.Stat_t{Uid: f.uid} }

func TestClearTokenOwnerRule(t *testing.T) {
	const svc = 0
	dir := fakeInfo{mode: os.ModeDir | 0o700, uid: svc}
	file := fakeInfo{mode: 0o600, uid: svc}
	if err := checkClearTokenFile("/var/lib/x/state.json", dir, file, svc); err != nil {
		t.Fatalf("root-owned 0600 file in a root-owned 0700 folder: %v", err)
	}
	for _, tc := range []struct {
		name      string
		dir, file fakeInfo
	}{
		{"file owned by another user", dir, fakeInfo{mode: 0o600, uid: 1000}},
		{"folder owned by another user", fakeInfo{mode: os.ModeDir | 0o700, uid: 1000}, file},
		{"file is a named pipe", dir, fakeInfo{mode: os.ModeNamedPipe | 0o600, uid: svc}},
		{"file is a folder", dir, fakeInfo{mode: os.ModeDir | 0o600, uid: svc}},
		{"file is setuid", dir, fakeInfo{mode: os.ModeSetuid | 0o600, uid: svc}},
		{"folder is not a folder", fakeInfo{mode: 0o700, uid: svc}, file},
		{"folder is sticky", fakeInfo{mode: os.ModeDir | os.ModeSticky | 0o700, uid: svc}, file},
	} {
		err := checkClearTokenFile("/var/lib/x/state.json", tc.dir, tc.file, svc)
		if err == nil || !strings.Contains(err.Error(), "/var/lib/x/state.json") {
			t.Fatalf("%s: %v, want an error naming the file", tc.name, err)
		}
	}
}
