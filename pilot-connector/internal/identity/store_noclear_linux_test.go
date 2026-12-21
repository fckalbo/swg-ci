//go:build linux

package identity

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// W7-LINUX R2: the shared Store.Save writes the device token in clear when the protector fails
// (store.go, "Fall back to plaintext if DPAPI unavailable"). On Linux it must refuse instead, say
// why, and leave no clear token in state.json.

// breakTokenKey makes the real Linux protector fail: the key's name is taken by a folder that is
// not empty, so no key can be read there and none can be renamed into place.
func breakTokenKey(t *testing.T) {
	t.Helper()
	kp := filepath.Join(state.Dir(), linuxTokenKeyFile)
	if err := os.MkdirAll(filepath.Join(kp, "occupied"), 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestLinuxSaveRefusesWhenTheTokenCannotBeProtected(t *testing.T) {
	s := linuxStore(t)
	breakTokenKey(t)
	const tok = "linux-token-that-must-not-land-in-clear"
	err := s.Save(context.Background(), ports.Identity{DeviceID: "dev-1", DeviceToken: tok, Server: "https://192.0.2.79:8443"})
	if err == nil {
		t.Fatal("the token could not be protected: Save must refuse, not write it in clear")
	}
	if !strings.Contains(err.Error(), "in clear") || !strings.Contains(err.Error(), linuxTokenKeyFile) {
		t.Fatalf("the refusal must say why (the key) and what was not done (no clear token), got %v", err)
	}
	raw, rerr := os.ReadFile(state.Path())
	if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		t.Fatal(rerr)
	}
	if bytes.Contains(raw, []byte(tok)) {
		t.Fatalf("state.json holds the device token in clear:\n%s", raw)
	}
}

func TestLinuxSaveWithoutAProtectorRefusesTheClearToken(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	s := &Store{} // no protector at all
	const tok = "linux-token-without-protector"
	if err := s.Save(context.Background(), ports.Identity{DeviceID: "dev-1", DeviceToken: tok}); err == nil {
		t.Fatal("no protector: Save must refuse, not write the token in clear")
	}
	if raw, _ := os.ReadFile(state.Path()); bytes.Contains(raw, []byte(tok)) {
		t.Fatalf("state.json holds the device token in clear:\n%s", raw)
	}
}

// An older agent's clear token found at load is moved to the protected form; when that cannot be
// done, Load says so instead of writing the clear token back.
func TestLinuxLoadSaysWhenAClearTokenCannotBeProtected(t *testing.T) {
	linuxStore(t)
	if err := state.Save(state.File{DeviceID: "dev-1", DeviceToken: "older-clear-token", Server: "https://192.0.2.79:8443"}); err != nil {
		t.Fatal(err)
	}
	breakTokenKey(t)
	if _, err := NewStore().Load(context.Background()); err == nil || !strings.Contains(err.Error(), "in clear") {
		t.Fatalf("the clear token could not be protected: Load must say so, got %v", err)
	}
}

// Nothing to protect, nothing refused: an identity without a token still saves.
func TestLinuxSaveWithoutATokenStillWorks(t *testing.T) {
	s := linuxStore(t)
	breakTokenKey(t)
	if err := s.Save(context.Background(), ports.Identity{DeviceID: "dev-1", Server: "https://192.0.2.79:8443"}); err != nil {
		t.Fatalf("no token, nothing to refuse: %v", err)
	}
}
