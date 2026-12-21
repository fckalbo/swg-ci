package identity

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// F-002 round 2: an agent with no pin may take unsigned sections over HTTPS verified against its
// CA file; a pinned agent never may. So a pin that was recorded must never read back as "never
// pinned" (ErrNoPin), whatever happened to its material.

// stripPinMaterial removes the pin itself (both forms), as a hand edit or a corruption would.
func stripPinMaterial(t *testing.T) {
	t.Helper()
	if err := state.PatchKeys(nil, pinKey, pinEncKey); err != nil {
		t.Fatal(err)
	}
}

// Never pinned (an enrolment older than the pin): ErrNoPin, the only state that may use the
// weaker rule.
func TestNeverPinnedIsErrNoPin(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	s := NewStore()
	ctx := context.Background()
	if err := s.Save(ctx, ports.Identity{DeviceID: "dev-1", DeviceToken: "tok", Server: "https://192.0.2.9:8443"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadPin(ctx); !errors.Is(err, ErrNoPin) {
		t.Fatalf("want ErrNoPin, got %v", err)
	}
}

// Pinned, then the pin material removed: an error, never ErrNoPin. Also after every state write
// the agent makes, and for both the plain and the protected form.
func TestPinnedStateWithoutPinMaterialIsNotUnpinned(t *testing.T) {
	for name, protect := range map[string]bool{"plain": false, "protected": true} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("PILOT_STATE_DIR", t.TempDir())
			s := &Store{}
			if protect {
				fakeDPAPI(s)
			}
			ctx := context.Background()
			b := pintest.New(t, "")
			tok, tok2 := "tok", "tok-2"
			if !protect && runtime.GOOS == "linux" {
				// W7-LINUX R2: Linux never writes a clear device token, so the plain form here
				// carries none; the plain pin form is still exercised.
				tok, tok2 = "", ""
			}
			if err := s.Save(ctx, ports.Identity{DeviceID: "dev-1", DeviceToken: tok, Server: "http://192.0.2.9:8010"}); err != nil {
				t.Fatal(err)
			}
			if err := s.SavePin(ctx, b.Pin); err != nil {
				t.Fatal(err)
			}
			// Every write that follows on a live agent: migration, token refresh, CA path,
			// legacy mirror, heartbeat, clear.
			for _, step := range []func() error{
				func() error { return s.SetServer(ctx, "https://192.0.2.9:8443") },
				func() error {
					return s.Save(ctx, ports.Identity{DeviceID: "dev-1", DeviceToken: tok2, Server: "https://192.0.2.9:8443"})
				},
				func() error { return state.SaveCACertPath("/tmp/x/appliance-ca.crt") },
				func() error {
					st, err := state.Load()
					if err != nil {
						return err
					}
					return state.Save(st)
				},
				func() error { return s.TouchHeartbeat(ctx) },
				func() error { return s.Clear(ctx) },
			} {
				if err := step(); err != nil {
					t.Fatal(err)
				}
			}
			stripPinMaterial(t)
			_, err := s.LoadPin(ctx)
			if err == nil || errors.Is(err, ErrNoPin) {
				t.Fatalf("a pinned agent whose pin is gone reads as %v; want an error that is not ErrNoPin", err)
			}
		})
	}
}

// Pin material replaced by another appliance's (consistent in itself): refused, not loaded.
func TestPinReplacedByAnotherApplianceIsRefused(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	s := NewStore()
	ctx := context.Background()
	b, other := pintest.New(t, ""), pintest.New(t, "")
	if err := s.SavePin(ctx, b.Pin); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(other.Pin)
	if err := state.PatchKeys(map[string]any{pinKey: json.RawMessage(raw)}, pinEncKey); err != nil {
		t.Fatal(err)
	}
	if p, err := s.LoadPin(ctx); err == nil || errors.Is(err, ErrNoPin) {
		t.Fatalf("another appliance's pin loaded (box key %s, err %v)", p.BoxKeySHA256, err)
	}
	// Enrolment (SavePin) is the only way to change it.
	if err := s.SavePin(ctx, other.Pin); err != nil {
		t.Fatal(err)
	}
	if p, err := s.LoadPin(ctx); err != nil || p.BoxKeySHA256 != other.Pin.BoxKeySHA256 {
		t.Fatalf("re-enrolment pin: %+v %v", p, err)
	}
}

// Round 3: RecordPin writes only the record, for a pin that loads, and never changes a record.
func TestRecordPin(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	s := &Store{}
	fakeDPAPI(s)
	ctx := context.Background()
	b, other := pintest.New(t, ""), pintest.New(t, "")
	if err := s.Save(ctx, ports.Identity{DeviceID: "dev-1", DeviceToken: "tok", Server: "https://192.0.2.9:8443"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SavePin(ctx, b.Pin); err != nil {
		t.Fatal(err)
	}
	if err := state.PatchKeys(nil, pinRecordKey); err != nil { // the round-1 shape
		t.Fatal(err)
	}
	before := rawState(t)
	if err := s.RecordPin(ctx); err != nil {
		t.Fatal(err)
	}
	after := rawState(t)
	if after[pinRecordKey] != b.Pin.BoxKeySHA256 {
		t.Fatalf("record=%v", after[pinRecordKey])
	}
	delete(after, pinRecordKey)
	if len(after) != len(before) {
		t.Fatalf("keys changed: before %d, after %d", len(before), len(after))
	}
	for k, v := range before {
		if fmt.Sprint(after[k]) != fmt.Sprint(v) {
			t.Fatalf("key %s changed", k)
		}
	}
	if id, _ := s.Load(ctx); id.DeviceToken != "tok" {
		t.Fatal("token lost")
	}

	// A record that disagrees stays, and the pin stays lost.
	if err := state.PatchKeys(map[string]any{pinRecordKey: other.Pin.BoxKeySHA256}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordPin(ctx); err != nil {
		t.Fatal(err)
	}
	if got := rawState(t)[pinRecordKey]; got != other.Pin.BoxKeySHA256 {
		t.Fatalf("record rewritten to %v", got)
	}
	if _, err := s.LoadPin(ctx); !errors.Is(err, ErrPinLost) {
		t.Fatalf("want ErrPinLost, got %v", err)
	}

	// No pin: nothing written, ErrNoPin.
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	if err := s.Save(ctx, ports.Identity{DeviceID: "dev-2", DeviceToken: "tok"}); err != nil {
		t.Fatal(err)
	}
	if err := s.RecordPin(ctx); !errors.Is(err, ErrNoPin) {
		t.Fatalf("want ErrNoPin, got %v", err)
	}
	if _, ok := rawState(t)[pinRecordKey]; ok {
		t.Fatal("a record was written for an agent with no pin")
	}
}
