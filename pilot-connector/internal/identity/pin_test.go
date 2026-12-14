package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// fakeDPAPI stands in for CryptProtectData: a reversible wrapper with an integrity marker.
func fakeDPAPI(s *Store) {
	s.ProtectToken = func(plain []byte) ([]byte, error) { return append([]byte("DPAPI:"), plain...), nil }
	s.UnprotectToken = func(blob []byte) ([]byte, error) {
		if !bytes.HasPrefix(blob, []byte("DPAPI:")) {
			return nil, errors.New("CryptUnprotectData: bad data")
		}
		return blob[len("DPAPI:"):], nil
	}
}

func rawState(t *testing.T) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(state.Path())
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestLoadPinWithoutPin(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	s := NewStore()
	if _, err := s.LoadPin(context.Background()); !errors.Is(err, ErrNoPin) {
		t.Fatalf("want ErrNoPin, got %v", err)
	}
}

// Frozen baseline item: like device_token_enc, the pin survives SaveCACertPath.
func TestPinSurvivesSaveCACertPath(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	s := &Store{}
	fakeDPAPI(s)
	ctx := context.Background()
	b := pintest.New(t, "")
	if err := s.Save(ctx, ports.Identity{DeviceID: "dev-1", DeviceToken: "tok", Server: "https://192.0.2.9:8443"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SavePin(ctx, b.Pin); err != nil {
		t.Fatal(err)
	}
	if err := state.SaveCACertPath(filepath.Join(state.Dir(), "appliance-ca.crt")); err != nil {
		t.Fatal(err)
	}
	got, err := s.LoadPin(ctx)
	if err != nil || got.BoxKeySHA256 != b.Pin.BoxKeySHA256 || got.CASHA256 != b.Pin.CASHA256 {
		t.Fatalf("pin lost after SaveCACertPath: %+v %v", got, err)
	}
	id, _ := s.Load(ctx)
	if id.DeviceToken != "tok" {
		t.Fatalf("token lost: %+v", id)
	}
}

// Every other state write (token refresh, URL migration and revert, legacy mirror, clear) keeps it.
func TestPinSurvivesEveryStateWrite(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	s := NewStore()
	ctx := context.Background()
	b := pintest.New(t, "")
	if err := s.SavePin(ctx, b.Pin); err != nil {
		t.Fatal(err)
	}
	steps := []struct {
		name string
		do   func() error
	}{
		{"identity Save (enrol / token refresh)", func() error {
			return s.Save(ctx, ports.Identity{DeviceID: "dev-1", DeviceToken: "tok-2", Server: "http://192.0.2.9:8010"})
		}},
		{"SetServer (migration)", func() error { return s.SetServer(ctx, "https://192.0.2.9:8443") }},
		{"SetServer (first-tick revert)", func() error { return s.SetServer(ctx, "http://192.0.2.9:8010") }},
		{"state.Save (legacy mirror)", func() error {
			st, err := state.Load()
			if err != nil {
				return err
			}
			st.DeviceID = "dev-1"
			return state.Save(st)
		}},
		{"TouchHeartbeat", func() error { return s.TouchHeartbeat(ctx) }},
		{"ClearEnrollment", state.ClearEnrollment},
		{"Clear", func() error { return s.Clear(ctx) }},
	}
	for _, step := range steps {
		if err := step.do(); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		got, err := s.LoadPin(ctx)
		if err != nil || got.BoxKeySHA256 != b.Pin.BoxKeySHA256 {
			t.Fatalf("pin lost after %s: %v", step.name, err)
		}
	}
}

func TestPinIsProtectedLikeTheToken(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	s := &Store{}
	fakeDPAPI(s)
	ctx := context.Background()
	b := pintest.New(t, "")
	if err := s.SavePin(ctx, b.Pin); err != nil {
		t.Fatal(err)
	}
	m := rawState(t)
	if _, plain := m[pinKey]; plain {
		t.Fatalf("pin stored in clear next to a protector: %v", m)
	}
	if _, enc := m[pinEncKey]; !enc {
		t.Fatalf("no %s in state.json: %v", pinEncKey, m)
	}
	if got, err := s.LoadPin(ctx); err != nil || got.BoxKeyPEM != b.Pin.BoxKeyPEM {
		t.Fatalf("protected pin round trip: %v", err)
	}

	// A tampered blob is not a pin.
	m[pinEncKey] = []byte("not-a-dpapi-blob")
	raw, _ := json.Marshal(m)
	if err := os.WriteFile(state.Path(), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadPin(ctx); err == nil || errors.Is(err, ErrNoPin) {
		t.Fatalf("tampered pin must be an error, got %v", err)
	}
}

func TestLoadPinRejectsSwappedKey(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	s := NewStore()
	ctx := context.Background()
	b := pintest.New(t, "")
	other := pintest.New(t, "")
	swapped := b.Pin
	swapped.BoxKeyPEM = other.Pin.BoxKeyPEM // key replaced, recorded hash kept
	raw, _ := json.Marshal(swapped)
	if err := state.PatchKeys(map[string]any{pinKey: json.RawMessage(raw)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadPin(ctx); err == nil {
		t.Fatal("a pin whose key does not match its hash must not load")
	}
	if err := s.SavePin(ctx, swapped); err == nil {
		t.Fatal("SavePin must refuse an inconsistent pin")
	}
}
