//go:build linux

package identity

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// W7-LINUX P1a: on Windows the device token is kept DPAPI-protected (device_token_enc); on Linux
// it sat in clear in state.json (gap probe P14). The Linux equivalent: an AES-GCM key in a separate
// owner-only file next to the state, refused when anyone else could read it or it is not a plain
// file of this user.

const linuxTokenKeyFile = "device-token.key"

func linuxStore(t *testing.T) *Store {
	t.Helper()
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	ClearProtectorsForTest()
	return NewStore()
}

func rawStateBytes(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile(state.Path())
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func keyPath(t *testing.T) string {
	t.Helper()
	p := filepath.Join(state.Dir(), linuxTokenKeyFile)
	if _, err := os.Lstat(p); err != nil {
		t.Fatalf("no token key next to the state (%s): %v", p, err)
	}
	return p
}

func TestLinuxSaveKeepsNoClearToken(t *testing.T) {
	s := linuxStore(t)
	const tok = "linux-device-token-0123456789"
	if err := s.Save(context.Background(), ports.Identity{DeviceID: "dev-1", DeviceToken: tok, Server: "https://192.0.2.79:8443"}); err != nil {
		t.Fatal(err)
	}
	raw := rawStateBytes(t)
	if bytes.Contains(raw, []byte(tok)) {
		t.Fatalf("state.json holds the device token in clear:\n%s", raw)
	}
	if !bytes.Contains(raw, []byte(`"device_token_enc"`)) {
		t.Fatalf("state.json has no device_token_enc:\n%s", raw)
	}
	id, err := NewStore().Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if id.DeviceToken != tok {
		t.Fatalf("token did not round-trip, got %q", id.DeviceToken)
	}
}

func TestLinuxTokenKeyIsOwnerOnly(t *testing.T) {
	s := linuxStore(t)
	if err := s.Save(context.Background(), ports.Identity{DeviceID: "dev-1", DeviceToken: "tok-1", Server: "https://192.0.2.79:8443"}); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(keyPath(t))
	if err != nil {
		t.Fatal(err)
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("token key must be a plain owner-only file, got %v", fi.Mode())
	}
}

// An agent enrolled by an earlier Linux build has its token in clear: the first load protects it.
func TestLinuxLoadMigratesAClearToken(t *testing.T) {
	linuxStore(t)
	const tok = "older-linux-clear-token-42"
	if err := state.Save(state.File{DeviceID: "dev-1", DeviceToken: tok, Server: "https://192.0.2.79:8443"}); err != nil {
		t.Fatal(err)
	}
	id, err := NewStore().Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if id.DeviceToken != tok {
		t.Fatalf("token lost in migration, got %q", id.DeviceToken)
	}
	if raw := rawStateBytes(t); bytes.Contains(raw, []byte(tok)) {
		t.Fatalf("the clear token must be gone after the first load:\n%s", raw)
	}
}

func TestLinuxLoadRefusesAKeyOthersCanRead(t *testing.T) {
	s := linuxStore(t)
	if err := s.Save(context.Background(), ports.Identity{DeviceID: "dev-1", DeviceToken: "tok-1", Server: "https://192.0.2.79:8443"}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(keyPath(t), 0o644); err != nil {
		t.Fatal(err)
	}
	id, _ := NewStore().Load(context.Background())
	if id.DeviceToken != "" {
		t.Fatal("a token key others can read must be refused, not used")
	}
}

func TestLinuxLoadRefusesASymlinkedKey(t *testing.T) {
	s := linuxStore(t)
	if err := s.Save(context.Background(), ports.Identity{DeviceID: "dev-1", DeviceToken: "tok-1", Server: "https://192.0.2.79:8443"}); err != nil {
		t.Fatal(err)
	}
	kp := keyPath(t)
	elsewhere := filepath.Join(t.TempDir(), "key")
	if err := os.Rename(kp, elsewhere); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, kp); err != nil {
		t.Fatal(err)
	}
	id, _ := NewStore().Load(context.Background())
	if id.DeviceToken != "" {
		t.Fatal("a token key that is a symlink must be refused, not followed")
	}
}

// A refused key is never used again, and the token is never written in clear because of it:
// the next write (enrolment) puts a new owner-only key in its place.
func TestLinuxSaveWithARefusedKeyNeverWritesTheClearToken(t *testing.T) {
	s := linuxStore(t)
	if err := s.Save(context.Background(), ports.Identity{DeviceID: "dev-1", DeviceToken: "tok-1", Server: "https://192.0.2.79:8443"}); err != nil {
		t.Fatal(err)
	}
	kp := keyPath(t)
	if err := os.Chmod(kp, 0o644); err != nil {
		t.Fatal(err)
	}
	const tok = "re-enrolled-token-987654321"
	if err := NewStore().Save(context.Background(), ports.Identity{DeviceID: "dev-2", DeviceToken: tok, Server: "https://192.0.2.79:8443"}); err != nil {
		t.Fatal(err)
	}
	if raw := rawStateBytes(t); bytes.Contains(raw, []byte(tok)) {
		t.Fatalf("state.json holds the device token in clear:\n%s", raw)
	}
	fi, err := os.Lstat(kp)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("the refused key must be replaced by an owner-only one, got %v", fi.Mode())
	}
	id, err := NewStore().Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if id.DeviceToken != tok {
		t.Fatalf("token did not round-trip under the new key, got %q", id.DeviceToken)
	}
}
