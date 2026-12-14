package app

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/trust"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// F-002 round 2, the CTO's ruling on an agent with NO pin (enrolled before r1.1.0, no
// box-public-key.pem in its install folder): it takes the unsigned sections only over HTTPS whose
// server certificate verifies against its recorded CA file. Never over plain HTTP, never with
// PILOT_INSECURE_SKIP_VERIFY, never with the system roots or without a CA file. CA, package and
// control-address orders stay refused with :no_pin; it reports appliance_pin "missing".
// An agent that HAS a pin never falls back to that rule, also when its pin material is gone.

func refusedNone(t *testing.T, ack domain.TelemetrySummary, sections ...string) {
	t.Helper()
	for _, code := range ack.Refused {
		for _, s := range sections {
			if strings.HasPrefix(code, s+":") {
				t.Fatalf("%s refused: %v", s, ack.Refused)
			}
		}
	}
}

// Yes: HTTPS verified against the recorded CA file. The settings are applied, the PC keeps
// following its appliance, and it still says it needs the agent update.
func TestUnpinnedAgentTakesSectionsOverItsCAFile(t *testing.T) {
	b := pintest.New(t, "")
	leaf := b.CA.ServerCert(t)
	appliance := newFakeAppliance(t, &leaf)
	appliance.serve(sectionsFor(realGateway))
	g := enrolledAgent(t, appliance.srv.URL, nil, b.CAPEM)

	g.tick(t)

	if got := g.applied(); !hasAll(got, "proxy", "dns", "firewall", "browser", "dlp") {
		t.Fatalf("an unpinned agent on HTTPS verified by its CA file applied %v, want all five", got)
	}
	if gw := g.pipeProxy(); gw != realGateway+":80" {
		t.Fatalf("tray pipe gateway=%q", gw)
	}
	ack := appliance.lastAck(t)
	if ack.AppliancePin != "missing" {
		t.Fatalf("appliance_pin=%q want missing (needs agent update)", ack.AppliancePin)
	}
	refusedNone(t, ack, "network", "dns", "firewall", "browser", "dlp")
}

// Same channel: what needs the pin stays refused with :no_pin, exactly as W2-Q decided.
func TestUnpinnedAgentStillRefusesSignedItems(t *testing.T) {
	b := pintest.New(t, "")
	leaf := b.CA.ServerCert(t)
	appliance := newFakeAppliance(t, &leaf)
	rotated := pintest.NewCA(t, "Rotated CA")
	rotatedFP, err := trust.FingerprintSHA256(rotated.PEM)
	if err != nil {
		t.Fatal(err)
	}
	ds := sectionsFor(realGateway)
	// With a fingerprint, as the appliance sends it: otherwise a PC that trusts its CA file has no
	// CA action to run and nothing to refuse.
	ds.Trust = pintest.SignTrust(b.Key, domain.TrustPolicy{CAFingerprint: rotatedFP, CACertPEM: string(rotated.PEM)})
	ds.Software.Browsers = []domain.SoftwareBrowser{pintest.SignSoftware(b.Key, domain.SoftwareBrowser{
		ID: "chrome", Version: "1", SHA256: strings.Repeat("ab", 32), URL: "/pilot/packages/chrome/1",
	})}
	ds.ControlPlaneURL = "https://192.0.2.50:8443"
	ds.ControlPlaneURLSignature = pintest.SignControlPlaneURL(b.Key, ds.ControlPlaneURL)
	appliance.serve(ds)
	g := enrolledAgent(t, appliance.srv.URL, nil, b.CAPEM)

	g.tick(t)

	ack := appliance.lastAck(t)
	if !hasAll(ack.Refused, "ca:no_pin", "software:chrome:no_pin", "control_plane:no_pin") {
		t.Fatalf("refused=%v, want the CA, the package and the control address refused :no_pin", ack.Refused)
	}
	if id, _ := g.app.Store.Load(context.Background()); id.Server != appliance.srv.URL {
		t.Fatalf("server moved to %s", id.Server)
	}
	if _, err := os.Stat(filepath.Join(state.Dir(), "appliance-ca.crt")); err == nil {
		t.Fatal("an unpinned agent wrote a CA from the network")
	}
}

// No: plain HTTP.
func TestUnpinnedAgentRefusesPlainHTTP(t *testing.T) {
	b := pintest.New(t, "")
	onHTTP := newFakeAppliance(t, nil)
	onHTTP.serve(sectionsFor(rogueGateway))
	g := enrolledAgent(t, onHTTP.srv.URL, nil, b.CAPEM)
	g.net.mode = "direct"

	g.tick(t)

	if got := g.applied(); len(got) != 0 {
		t.Fatalf("an unpinned agent applied %v from plain HTTP", got)
	}
	if ack := onHTTP.lastAck(t); !hasAll(ack.Refused, "network:no_pin", "dns:no_pin", "firewall:no_pin", "browser:no_pin", "dlp:no_pin") {
		t.Fatalf("refused=%v", ack.Refused)
	}
}

// No: PILOT_INSECURE_SKIP_VERIFY, whether the server is the right one or not.
func TestUnpinnedAgentRefusesWithSkipVerify(t *testing.T) {
	for name, fromOtherCA := range map[string]bool{"server from its CA": false, "server from another CA": true} {
		t.Run(name, func(t *testing.T) {
			b := pintest.New(t, "")
			issuer := b.CA
			if fromOtherCA {
				issuer = pintest.NewCA(t, "Another CA")
			}
			leaf := issuer.ServerCert(t)
			appliance := newFakeAppliance(t, &leaf)
			appliance.serve(sectionsFor(rogueGateway))
			enrolState(t, appliance.srv.URL, nil, b.CAPEM)
			t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "1")
			g, err := startAgent(t)
			if err != nil {
				t.Fatal(err)
			}
			g.tick(t)
			if got := g.applied(); len(got) != 0 {
				t.Fatalf("applied %v with certificate checking off", got)
			}
			if ack := appliance.lastAck(t); !hasAll(ack.Refused, "network:no_pin") {
				t.Fatalf("refused=%v", ack.Refused)
			}
		})
	}
}

// No: a server outside the CA file; no CA file recorded (the system roots); a CA file with no
// certificate in it.
func TestUnpinnedAgentWithoutAVerifyingCAFile(t *testing.T) {
	for _, tc := range []string{"server from another CA", "no CA file recorded", "CA file without a certificate"} {
		t.Run(tc, func(t *testing.T) {
			b := pintest.New(t, "")
			issuer := b.CA
			if tc == "server from another CA" {
				issuer = pintest.NewCA(t, "Another CA")
			}
			leaf := issuer.ServerCert(t)
			appliance := newFakeAppliance(t, &leaf)
			appliance.serve(sectionsFor(rogueGateway))
			caPEM := b.CAPEM
			if tc == "CA file without a certificate" {
				caPEM = []byte("no certificate here\n")
			}
			caPath := enrolState(t, appliance.srv.URL, nil, caPEM)
			if tc == "no CA file recorded" {
				st, _ := state.Load()
				st.CACertPath = ""
				if err := state.Save(st); err != nil {
					t.Fatal(err)
				}
				_ = os.Remove(caPath)
			}
			g, err := startAgent(t)
			if err == nil {
				_ = g.app.Reconciler.Once(context.Background())
				if got := g.applied(); len(got) != 0 {
					t.Fatalf("applied %v", got)
				}
			}
			if fetches, _ := appliance.counts(); fetches != 0 {
				t.Fatalf("the agent took desired state from a server its CA file does not verify (%d fetches)", fetches)
			}
		})
	}
}

// markPinnedWithout leaves state.json saying "pinned" (the record SavePin writes) with the pin
// material gone or replaced, as a hand edit or a corruption would.
func markPinnedWithout(t *testing.T, recorded pintest.Bundle, material any) {
	t.Helper()
	if err := identity.NewStore().SavePin(context.Background(), recorded.Pin); err != nil {
		t.Fatal(err)
	}
	set, del := map[string]any{}, []string{"appliance_pin_enc"}
	if material == nil {
		del = append(del, "appliance_pin")
	} else {
		raw, _ := json.Marshal(material)
		set["appliance_pin"] = json.RawMessage(raw)
	}
	if err := state.PatchKeys(set, del...); err != nil {
		t.Fatal(err)
	}
}

// A pinned agent whose pin is gone, unreadable or replaced does not fall back to the rule for
// agents that never had one: it refuses every order, says why in the ack (":pin_lost"), keeps
// reporting over its CA file, and does not re-pin itself from the install folder.
func TestLostPinRefusesEverythingVisibly(t *testing.T) {
	other := pintest.New(t, "")
	broken := other.Pin
	broken.BoxKeySHA256 = strings.Repeat("0", 64) // not the hash of its key
	for name, material := range map[string]any{
		"pin removed":              nil,
		"pin corrupt":              broken,
		"pin of another appliance": other.Pin,
	} {
		t.Run(name, func(t *testing.T) {
			b := pintest.New(t, "")
			leaf := b.CA.ServerCert(t)
			appliance := newFakeAppliance(t, &leaf)
			ds := sectionsFor(realGateway)
			ds.ControlPlaneURL = "https://192.0.2.50:8443"
			ds.ControlPlaneURLSignature = pintest.SignControlPlaneURL(b.Key, ds.ControlPlaneURL)
			appliance.serve(ds)
			enrolState(t, appliance.srv.URL, nil, b.CAPEM)
			markPinnedWithout(t, b, material)
			// The same bundle next to the binary: no silent re-pin from it.
			if exe, err := os.Executable(); err == nil {
				dir := filepath.Dir(exe)
				pinBundleFiles(t, dir, b)
			}

			g, err := startAgent(t)
			if err != nil {
				t.Fatal(err)
			}
			g.tick(t)

			if got := g.applied(); len(got) != 0 {
				t.Fatalf("an agent that lost its pin applied %v", got)
			}
			ack := appliance.lastAck(t)
			if ack.AppliancePin != "missing" || !hasAll(ack.Refused, "network:pin_lost", "dns:pin_lost", "firewall:pin_lost", "browser:pin_lost", "dlp:pin_lost") {
				t.Fatalf("ack appliance_pin=%q refused=%v, want every section refused :pin_lost", ack.AppliancePin, ack.Refused)
			}
			if id, _ := g.app.Store.Load(context.Background()); id.Server != appliance.srv.URL {
				t.Fatalf("server moved to %s", id.Server)
			}
		})
	}
}

// A pinned agent whose pin is gone does not honour PILOT_INSECURE_SKIP_VERIFY either: a server
// from another CA gets no request.
func TestLostPinIgnoresSkipVerify(t *testing.T) {
	b := pintest.New(t, "")
	other := pintest.NewCA(t, "Another CA")
	leaf := other.ServerCert(t)
	rogue := newFakeAppliance(t, &leaf)
	rogue.serve(sectionsFor(rogueGateway))
	enrolState(t, rogue.srv.URL, nil, b.CAPEM)
	markPinnedWithout(t, b, nil)
	t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "1")

	g, err := startAgent(t)
	if err == nil {
		_ = g.app.Reconciler.Once(context.Background())
		if got := g.applied(); len(got) != 0 {
			t.Fatalf("applied %v", got)
		}
	}
	if fetches, _ := rogue.counts(); fetches != 0 {
		t.Fatalf("certificate checking was off for an agent that had a pin (%d fetches)", fetches)
	}
}

// pinBundleFiles writes the bundle's CA and box key into dir (the install folder role) and
// removes them when the test ends.
func pinBundleFiles(t *testing.T, dir string, b pintest.Bundle) {
	t.Helper()
	files := map[string][]byte{pin.BundleCAFile: b.CAPEM, pin.BundleBoxKeyFile: b.BoxKeyPEM}
	for name, raw := range files {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, raw, 0o644); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Remove(path) })
	}
}

func rawStateKey(t *testing.T, key string) any {
	t.Helper()
	raw, err := os.ReadFile(state.Path())
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m[key]
}

// Round 3 (review P2): a pin saved before the "appliance_pinned" record existed (round 1) gets the
// record at the next service start, so removing the pin material afterwards reads as a lost pin,
// never as an agent that was never pinned. The token survives the write.
func TestServiceStartRecordsAPinSavedBeforeTheRecord(t *testing.T) {
	b := pintest.New(t, "")
	leaf := b.CA.ServerCert(t)
	appliance := newFakeAppliance(t, &leaf)
	appliance.serve(sectionsFor(realGateway))
	enrolState(t, appliance.srv.URL, &b, b.CAPEM)
	if err := state.PatchKeys(nil, "appliance_pinned"); err != nil { // the round-1 shape
		t.Fatal(err)
	}

	if _, err := startAgent(t); err != nil {
		t.Fatal(err)
	}

	if got := rawStateKey(t, "appliance_pinned"); got != b.Pin.BoxKeySHA256 {
		t.Fatalf("after the service start appliance_pinned=%v, want %s", got, b.Pin.BoxKeySHA256)
	}
	store := identity.NewStore()
	if id, _ := store.Load(context.Background()); id.DeviceToken != "tok" || id.DeviceID != "dev-1" {
		t.Fatalf("identity changed by the record write: %+v", id)
	}
	if err := state.PatchKeys(nil, "appliance_pin", "appliance_pin_enc"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.LoadPin(context.Background()); !errors.Is(err, identity.ErrPinLost) {
		t.Fatalf("pin material removed after the start reads as %v, want ErrPinLost", err)
	}
	g, err := startAgent(t)
	if err != nil {
		t.Fatal(err)
	}
	g.tick(t)
	if got := g.applied(); len(got) != 0 {
		t.Fatalf("applied %v after the pin was removed", got)
	}
}

// A record that disagrees with the pin is not overwritten at start: the pin stays lost.
func TestServiceStartKeepsADisagreeingRecord(t *testing.T) {
	b, other := pintest.New(t, ""), pintest.New(t, "")
	enrolState(t, "https://192.0.2.9:8443", &b, b.CAPEM)
	if err := state.PatchKeys(map[string]any{"appliance_pinned": other.Pin.BoxKeySHA256}); err != nil {
		t.Fatal(err)
	}
	if _, err := startAgent(t); err != nil {
		t.Fatal(err)
	}
	if got := rawStateKey(t, "appliance_pinned"); got != other.Pin.BoxKeySHA256 {
		t.Fatalf("a disagreeing record was rewritten to %v", got)
	}
	if _, err := identity.NewStore().LoadPin(context.Background()); !errors.Is(err, identity.ErrPinLost) {
		t.Fatalf("want ErrPinLost, got %v", err)
	}
}
