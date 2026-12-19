package pin_test

import (
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
)

func TestAcceptRefusesStaleCounterAndOldForm(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	b := pintest.New(t, "")
	store := &pin.CounterStore{}
	pkg := domain.SoftwareBrowser{
		ID: "chrome", Version: "1", URL: "/u", SHA256: "ab",
		Counter: 2, IssuedAt: "2026-12-18T12:00:00Z",
	}
	pkg = pintest.SignSoftware(b.Key, pkg)
	if err := b.Pin.AcceptSoftware(pkg, store); err != nil {
		t.Fatal(err)
	}
	lower := pkg
	lower.Counter = 1
	lower = pintest.SignSoftware(b.Key, lower)
	if got := refusalCode(b.Pin.AcceptSoftware(lower, store)); got != "software:chrome:stale_counter" {
		t.Fatalf("want stale_counter, got %q", got)
	}
	legacy := domain.SoftwareBrowser{ID: "chrome", Version: "1", URL: "/u", SHA256: "ab"}
	legacy = pintest.SignSoftware(b.Key, legacy)
	if got := refusalCode(b.Pin.AcceptSoftware(legacy, store)); got != "software:chrome:old_form" {
		t.Fatalf("want old_form after new form, got %q", got)
	}
}

func TestAcceptEqualCounterIsReDelivery(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	b := pintest.New(t, "")
	store := &pin.CounterStore{}
	pkg := domain.SoftwareBrowser{
		ID: "chrome", Version: "1", URL: "/u", SHA256: "ab",
		Counter: 5, IssuedAt: "2026-12-18T12:00:00Z",
	}
	pkg = pintest.SignSoftware(b.Key, pkg)
	if err := b.Pin.AcceptSoftware(pkg, store); err != nil {
		t.Fatal(err)
	}
	// Same desired state re-sent every heartbeat: equal counter must be accepted.
	if err := b.Pin.AcceptSoftware(pkg, store); err != nil {
		t.Fatalf("equal counter re-delivery must be accepted: %v", err)
	}
	lower := pkg
	lower.Counter = 4
	lower = pintest.SignSoftware(b.Key, lower)
	if got := refusalCode(b.Pin.AcceptSoftware(lower, store)); got != "software:chrome:stale_counter" {
		t.Fatalf("want stale_counter for lower, got %q", got)
	}
}

func TestAcceptControlPlaneBindsHostPort(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	b := pintest.New(t, "")
	store := &pin.CounterStore{}
	url := "https://203.0.113.50:8443"
	fresh := pin.Freshness{Counter: 1, IssuedAt: "2026-12-18T12:00:00Z"}
	sig := pintest.SignControlPlaneURL(b.Key, url)
	sigV2 := pintest.SignControlPlaneURLV2(b.Key, url, fresh)
	if err := b.Pin.AcceptControlPlaneURL(url, sig, sigV2, fresh, store); err != nil {
		t.Fatal(err)
	}
	// Same v2 signature bytes cannot authorise a different host (F-130).
	other := "https://198.51.100.50:8443"
	if got := refusalCode(b.Pin.AcceptControlPlaneURL(other, sig, sigV2, fresh, store)); got != "control_plane:bad_signature" {
		t.Fatalf("want bad_signature for host swap, got %q", got)
	}
}

func TestV1AcceptedBeforeV2ThenRefused(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	b := pintest.New(t, "")
	store := &pin.CounterStore{}
	legacy := pintest.SignSoftware(b.Key, domain.SoftwareBrowser{ID: "chrome", Version: "1", URL: "/u", SHA256: "ab"})
	if err := b.Pin.AcceptSoftware(legacy, store); err != nil {
		t.Fatalf("v1-only must be accepted before any v2: %v", err)
	}
	v2 := pintest.SignSoftware(b.Key, domain.SoftwareBrowser{
		ID: "chrome", Version: "1", URL: "/u", SHA256: "ab",
		Counter: 1, IssuedAt: "2026-12-18T12:00:00Z",
	})
	if err := b.Pin.AcceptSoftware(v2, store); err != nil {
		t.Fatal(err)
	}
	if got := refusalCode(b.Pin.AcceptSoftware(legacy, store)); got != "software:chrome:old_form" {
		t.Fatalf("want old_form after v2, got %q", got)
	}
}
