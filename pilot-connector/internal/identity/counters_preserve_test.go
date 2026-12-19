package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// seedCountersAndUnknown writes F-115 high-water marks plus an unrelated key that
// identity.Save must not own or erase (review P0).
func seedCountersAndUnknown(t *testing.T) {
	t.Helper()
	if err := state.PatchKeys(map[string]any{
		"signed_counters":    map[string]any{"swg-agent-trust-v2": int64(99)},
		"lab_unknown_marker": "keep-me",
	}); err != nil {
		t.Fatal(err)
	}
}

func assertCountersAndUnknownKept(t *testing.T) {
	t.Helper()
	raw, err := os.ReadFile(state.Path())
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	sc, ok := m["signed_counters"].(map[string]any)
	if !ok {
		t.Fatalf("signed_counters missing after identity write: %s", raw)
	}
	if got, _ := sc["swg-agent-trust-v2"].(float64); got != 99 {
		t.Fatalf("signed_counters wiped/changed: %v", sc)
	}
	if m["lab_unknown_marker"] != "keep-me" {
		t.Fatalf("unknown key erased: %s", raw)
	}
}

func TestSaveKeepsSignedCountersAndUnknownKeys(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	s := NewStore()
	ctx := context.Background()
	if err := s.Save(ctx, ports.Identity{DeviceID: "dev-1", DeviceToken: "tok", Server: "http://192.0.2.1:8010"}); err != nil {
		t.Fatal(err)
	}
	seedCountersAndUnknown(t)
	if err := s.Save(ctx, ports.Identity{DeviceID: "dev-1", DeviceToken: "tok-2", Server: "http://192.0.2.1:8010"}); err != nil {
		t.Fatal(err)
	}
	assertCountersAndUnknownKept(t)
}

func TestSetServerKeepsSignedCountersAndUnknownKeys(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	s := NewStore()
	ctx := context.Background()
	if err := s.Save(ctx, ports.Identity{DeviceID: "dev-1", DeviceToken: "tok", Server: "http://192.0.2.1:8010"}); err != nil {
		t.Fatal(err)
	}
	seedCountersAndUnknown(t)
	if err := s.SetServer(ctx, "https://192.0.2.9:8443/"); err != nil {
		t.Fatal(err)
	}
	assertCountersAndUnknownKept(t)
}

func TestTouchHeartbeatKeepsSignedCountersAndUnknownKeys(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	s := NewStore()
	ctx := context.Background()
	if err := s.Save(ctx, ports.Identity{DeviceID: "dev-1", DeviceToken: "tok", Server: "http://192.0.2.1:8010"}); err != nil {
		t.Fatal(err)
	}
	seedCountersAndUnknown(t)
	if err := s.TouchHeartbeat(ctx); err != nil {
		t.Fatal(err)
	}
	assertCountersAndUnknownKept(t)
}

// Clear-token migrate-on-load calls Save; that must not wipe F-115 marks (review P0).
func TestLoadClearTokenMigrateKeepsSignedCounters(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	SetProtectorsForTest(
		func(plain []byte) ([]byte, error) { return append([]byte("DPAPI:"), plain...), nil },
		func(blob []byte) ([]byte, error) {
			if !bytes.HasPrefix(blob, []byte("DPAPI:")) {
				return nil, errors.New("bad DPAPI blob")
			}
			return blob[len("DPAPI:"):], nil
		},
	)
	t.Cleanup(ClearProtectorsForTest)

	if err := state.Save(state.File{DeviceID: "dev-1", DeviceToken: "tok-clear", Server: "http://192.0.2.1:8010"}); err != nil {
		t.Fatal(err)
	}
	seedCountersAndUnknown(t)
	if _, err := NewStore().Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	assertCountersAndUnknownKept(t)
}
