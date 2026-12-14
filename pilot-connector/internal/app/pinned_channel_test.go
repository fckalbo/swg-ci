package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/trust"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
)

// F-002, what the agent accepts as its HTTPS control plane (:8443 role). The pinned CA is the
// one recorded at enrolment (pin.CASHA256); the CA file on disk and PILOT_CA_CERT only say
// where to read it from.

// A server whose certificate comes from another CA is refused: no request carries the token.
func TestControlPlaneRefusesServerFromAnotherCA(t *testing.T) {
	b := pintest.New(t, "")
	other := pintest.NewCA(t, "Another CA")
	leaf := other.ServerCert(t)
	rogue := newFakeAppliance(t, &leaf)
	rogue.serve(sectionsFor(rogueGateway))
	g := enrolledAgent(t, rogue.srv.URL, &b, b.CAPEM)

	err := g.app.Reconciler.Once(context.Background())

	if err == nil || !strings.Contains(err.Error(), "x509") {
		t.Fatalf("want a certificate error, got %v", err)
	}
	if fetches, _ := rogue.counts(); fetches != 0 || len(g.applied()) != 0 {
		t.Fatalf("server from another CA was used: fetches=%d applied=%v", fetches, g.applied())
	}
}

// Replacing the CA file the agent reads (or pointing PILOT_CA_CERT at another one) does not
// make a server from that other CA the control plane: the pin recorded at enrolment decides.
func TestControlPlaneRefusesAReplacedCAFile(t *testing.T) {
	for _, how := range []string{"ca_cert_path file replaced", "PILOT_CA_CERT points at another CA"} {
		t.Run(how, func(t *testing.T) {
			b := pintest.New(t, "")
			other := pintest.NewCA(t, "Replacement CA")
			leaf := other.ServerCert(t)
			rogue := newFakeAppliance(t, &leaf)
			rogue.serve(sectionsFor(rogueGateway))
			if how == "ca_cert_path file replaced" {
				enrolState(t, rogue.srv.URL, &b, other.PEM)
			} else {
				enrolState(t, rogue.srv.URL, &b, b.CAPEM)
				elsewhere := filepath.Join(t.TempDir(), "ca.crt")
				if err := os.WriteFile(elsewhere, other.PEM, 0o644); err != nil {
					t.Fatal(err)
				}
				t.Setenv("PILOT_CA_CERT", elsewhere)
			}

			g, err := startAgent(t)
			if err == nil {
				_ = g.app.Reconciler.Once(context.Background())
				if got := g.applied(); len(got) != 0 {
					t.Fatalf("orders from a server outside the pinned CA were applied: %v", got)
				}
			}
			if fetches, _ := rogue.counts(); fetches != 0 {
				t.Fatalf("a server outside the pinned CA was accepted as the control plane (%d fetches)", fetches)
			}
		})
	}
}

// The same on the move to HTTPS: the signed address is genuine, but the host that answers there
// presents a certificate from the CA that replaced the file. The probe must not accept it.
func TestMigrationRefusesAServerOutsideThePinnedCA(t *testing.T) {
	b := pintest.New(t, "")
	other := pintest.NewCA(t, "Replacement CA")
	leaf := other.ServerCert(t)
	rogue8443 := newFakeAppliance(t, &leaf)
	on8010 := newFakeAppliance(t, nil)
	on8010.serve(domain.DesiredState{
		Version:                  7,
		ControlPlaneURL:          rogue8443.srv.URL,
		ControlPlaneURLSignature: pintest.SignControlPlaneURL(b.Key, rogue8443.srv.URL),
	})
	enrolState(t, on8010.srv.URL, &b, other.PEM)

	g, err := startAgent(t)
	if err == nil {
		_ = g.app.Reconciler.Once(context.Background())
		id, _ := g.app.Store.Load(context.Background())
		if id.Server != on8010.srv.URL {
			t.Fatalf("the agent moved to %s, a server outside the pinned CA", id.Server)
		}
	}
	if _, probes := rogue8443.counts(); probes != 0 {
		t.Fatalf("the probe accepted a server outside the pinned CA (%d requests with the token)", probes)
	}
}

// "A different box key on :8443": TLS never shows a box key. A server with a certificate from
// the pinned CA is the control channel whatever key it signs with; what it signs with another
// box key (CA, package, control address) is refused, each with its code.
func TestAnotherBoxKeyOnThePinnedChannel(t *testing.T) {
	b := pintest.New(t, "")
	stranger := pintest.New(t, "") // only its box key is used
	leaf := b.CA.ServerCert(t)
	appliance := newFakeAppliance(t, &leaf)
	otherCA := pintest.NewCA(t, "Pushed CA")
	otherFP, err := trust.FingerprintSHA256(otherCA.PEM)
	if err != nil {
		t.Fatal(err)
	}
	ds := sectionsFor(realGateway)
	ds.Trust = pintest.SignTrust(stranger.Key, domain.TrustPolicy{CAFingerprint: otherFP, CACertPEM: string(otherCA.PEM)})
	ds.Software.Browsers = []domain.SoftwareBrowser{pintest.SignSoftware(stranger.Key, domain.SoftwareBrowser{
		ID: "chrome", Version: "1", SHA256: strings.Repeat("ab", 32), URL: "/pilot/packages/chrome/1",
	})}
	ds.ControlPlaneURL = "https://192.0.2.50:8443"
	ds.ControlPlaneURLSignature = pintest.SignControlPlaneURL(stranger.Key, ds.ControlPlaneURL)
	appliance.serve(ds)
	g := enrolledAgent(t, appliance.srv.URL, &b, b.CAPEM)

	g.tick(t)

	ack := appliance.lastAck(t)
	if !hasAll(ack.Refused, "control_plane:bad_signature", "ca:bad_signature", "software:chrome:bad_signature") {
		t.Fatalf("refused=%v, want the three signed items refused", ack.Refused)
	}
	id, _ := g.app.Store.Load(context.Background())
	if id.Server != appliance.srv.URL {
		t.Fatalf("server moved to %s", id.Server)
	}
	if _, err := os.Stat(filepath.Join(os.Getenv("PILOT_STATE_DIR"), "appliance-ca.crt")); err == nil {
		t.Fatal("a CA signed by another box key was written")
	}
	// The unsigned sections are honoured: the channel is the pinned one.
	if got := g.applied(); !hasAll(got, "proxy", "dns", "firewall", "browser") {
		t.Fatalf("applied=%v", got)
	}
}

// A CA rotation signed by the pinned box key moves the control channel to the new CA: the order
// stages it as the next CA (W2-PF15: the pinned CA and ca_cert_path stay); after a service restart
// the agent talks to a server certified by the new CA, with the same token and the same box key,
// its sections are honoured, and the new CA becomes the pinned CA.
func TestSignedCARotationKeepsTheControlChannel(t *testing.T) {
	b := pintest.New(t, "")
	oldLeaf := b.CA.ServerCert(t)
	before := newFakeAppliance(t, &oldLeaf)
	newCA := pintest.NewCA(t, "Rotated Appliance CA")
	before.serve(rotationOrder(t, b, b.CAPEM, newCA)) // the box format while a CA is staged (W2-PF11)
	g := enrolledAgent(t, before.srv.URL, &b, b.CAPEM)

	g.tick(t)

	if ack := before.lastAck(t); len(ack.Refused) != 0 {
		t.Fatalf("a CA signed by the pinned box key was refused: %v", ack.Refused)
	}
	ctx := context.Background()
	id, _ := g.app.Store.Load(ctx)
	if id.DeviceToken != "tok" || certFromFile(id.CACertPath, b.Pin.CASHA256) == nil {
		t.Fatalf("after the order: token=%q, ca_cert_path=%q must hold the pinned CA until the promotion", id.DeviceToken, id.CACertPath)
	}
	p, err := g.app.Store.LoadPin(ctx)
	if err != nil || p.BoxKeySHA256 != b.Pin.BoxKeySHA256 || p.CASHA256 != b.Pin.CASHA256 || p.NextCAPEM == "" {
		t.Fatalf("after the order: pin %+v %v; want the same box key and pinned CA, and a next CA", p, err)
	}

	// The appliance now serves a certificate from the new CA; the service restarts.
	newLeaf := newCA.ServerCert(t)
	after := newFakeAppliance(t, &newLeaf)
	after.serve(sectionsFor(realGateway))
	if err := g.app.Store.SetServer(ctx, after.srv.URL); err != nil {
		t.Fatal(err)
	}
	restarted, err := startAgent(t)
	if err != nil {
		t.Fatalf("restart after a signed CA rotation: %v", err)
	}
	restarted.tick(t)
	if got := restarted.applied(); !hasAll(got, "proxy", "dns", "firewall", "browser") {
		t.Fatalf("after rotation and restart applied=%v refused=%v", got, after.lastAck(t).Refused)
	}
	if got := pinnedCA(t); got != caSHA256(newCA) {
		t.Fatalf("pinned %s after a verified exchange with the new CA", got)
	}
}

// An agent enrolled before the pin takes it from the bundle files next to its binary when the
// new binary first starts. Its HTTPS channel is the pinned one from that first start on.
func TestAgentUpdatePinsBeforeTheFirstTick(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Skip("no executable path")
	}
	installDir := filepath.Dir(exe)
	b := pintest.New(t, installDir) // what Install-SWG-Agent.ps1 copies next to the binaries
	t.Cleanup(func() {
		_ = os.Remove(filepath.Join(installDir, pin.BundleCAFile))
		_ = os.Remove(filepath.Join(installDir, pin.BundleBoxKeyFile))
	})
	leaf := b.CA.ServerCert(t)
	appliance := newFakeAppliance(t, &leaf)
	appliance.serve(sectionsFor(realGateway))
	g := enrolledAgent(t, appliance.srv.URL, nil, b.CAPEM)

	g.tick(t)

	ack := appliance.lastAck(t)
	if ack.AppliancePin != "pinned" || len(ack.Refused) != 0 {
		t.Fatalf("first tick after the agent update: appliance_pin=%q refused=%v", ack.AppliancePin, ack.Refused)
	}
	if got := g.applied(); !hasAll(got, "proxy", "dns", "firewall", "browser") {
		t.Fatalf("applied=%v", got)
	}
}
