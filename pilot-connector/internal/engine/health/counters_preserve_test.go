package health

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

type refreshPolicy struct {
	fakePolicy
}

func (r *refreshPolicy) RefreshDeviceToken(ctx context.Context, deviceToken string) (string, error) {
	_ = ctx
	_ = deviceToken
	return "tok-refreshed", nil
}

func jwtExp(exp int64) string {
	payload, _ := json.Marshal(map[string]int64{"exp": exp})
	return "eyJhbGciOiJub25lIn0." + base64.RawURLEncoding.EncodeToString(payload) + ".x"
}

// Token refresh persists via identity.Save; F-115 marks must survive (review P0).
func TestMaybeRefreshTokenKeepsSignedCounters(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	t.Setenv("PILOT_FORCE_TOKEN_REFRESH", "1")
	store := identity.NewStore()
	ctx := context.Background()
	tok := jwtExp(time.Now().UTC().Add(48 * time.Hour).Unix())
	if err := store.Save(ctx, ports.Identity{DeviceID: "dev-1", DeviceToken: tok, Server: "http://192.0.2.1:8010"}); err != nil {
		t.Fatal(err)
	}
	if err := state.PatchKeys(map[string]any{
		"signed_counters":    map[string]any{"swg-agent-trust-v2": int64(99)},
		"lab_unknown_marker": "keep-me",
	}); err != nil {
		t.Fatal(err)
	}
	r := &Reconciler{
		Identity: store,
		Clients:  staticPolicy{&refreshPolicy{}},
	}
	id, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := r.maybeRefreshToken(ctx, id)
	if got.DeviceToken != "tok-refreshed" {
		t.Fatalf("token not refreshed: %+v", got)
	}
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
		t.Fatalf("signed_counters missing after token refresh: %s", raw)
	}
	if v, _ := sc["swg-agent-trust-v2"].(float64); v != 99 {
		t.Fatalf("signed_counters changed: %v", sc)
	}
	if m["lab_unknown_marker"] != "keep-me" {
		t.Fatalf("unknown key erased: %s", raw)
	}
}
