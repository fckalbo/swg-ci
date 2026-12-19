package pin_test

import (
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
)

// A Go agent that already holds a v2 control-plane high-water must accept a :8010
// bootstrap answer that carries the v2 signature fields (review P2).
func TestBootstrapViewV2AcceptedAfterHighWater(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	b := pintest.New(t, "")
	store := &pin.CounterStore{}
	url := "https://203.0.113.50:8443"
	prior := pin.Freshness{Counter: 5, IssuedAt: "2026-12-18T11:00:00Z"}
	if err := b.Pin.AcceptControlPlaneURL(
		url,
		pintest.SignControlPlaneURL(b.Key, url),
		pintest.SignControlPlaneURLV2(b.Key, url, prior),
		prior,
		store,
	); err != nil {
		t.Fatal(err)
	}

	// Bootstrap without v2 fields: old_form (agent stuck off plane).
	if got := refusalCode(b.Pin.AcceptControlPlaneURL(
		url, pintest.SignControlPlaneURL(b.Key, url), "", pin.Freshness{}, store,
	)); got != "control_plane:old_form" {
		t.Fatalf("v1-only bootstrap after v2 high-water: want old_form, got %q", got)
	}

	// Bootstrap with v2 fields (what :8010 must copy): accepted.
	boot := pin.Freshness{Counter: 6, IssuedAt: "2026-12-18T12:00:00Z"}
	if err := b.Pin.AcceptControlPlaneURL(
		url,
		pintest.SignControlPlaneURL(b.Key, url),
		pintest.SignControlPlaneURLV2(b.Key, url, boot),
		boot,
		store,
	); err != nil {
		t.Fatalf("v2 bootstrap after high-water must be accepted: %v", err)
	}
}
