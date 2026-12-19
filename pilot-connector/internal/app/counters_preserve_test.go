package app

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// MigrateControlPlane / first-tick undo both call SetServer → identity.Save.
// F-115 marks must survive both writes (review P0).
func TestMigrateAndRevertKeepSignedCounters(t *testing.T) {
	ok, _ := statusServer(t, true)
	a, _ := enrolledApp(t, "http://192.0.2.1:8010", caFileFor(t, ok))
	if err := state.PatchKeys(map[string]any{
		"signed_counters":    map[string]any{"swg-agent-trust-v2": int64(99)},
		"lab_unknown_marker": "keep-me",
	}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	undo, err := a.MigrateControlPlane(ctx, ok.URL)
	if err != nil {
		t.Fatal(err)
	}
	assertCountersKept(t)
	if undo == nil {
		t.Fatal("expected undo")
	}
	if err := undo(); err != nil {
		t.Fatal(err)
	}
	assertCountersKept(t)
}

func assertCountersKept(t *testing.T) {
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
		t.Fatalf("signed_counters missing: %s", raw)
	}
	if v, _ := sc["swg-agent-trust-v2"].(float64); v != 99 {
		t.Fatalf("signed_counters changed: %v", sc)
	}
	if m["lab_unknown_marker"] != "keep-me" {
		t.Fatalf("unknown key erased: %s", raw)
	}
}
