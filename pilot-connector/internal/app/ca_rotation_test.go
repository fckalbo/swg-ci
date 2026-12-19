package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/trust"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// W2-PF15, CTO ruling (23): a CA rotation with pinned agents is a dual-trust transition. While the
// box stages a new CA it publishes it as a box-signed CA order (trust.ca_cert_pem + signature, the
// W2-Q order); at confirm it re-issues the :8443 leaf under the new CA. The agent keeps its pinned
// CA, takes the signed new CA as its NEXT CA, trusts {pinned, next} on :8443, and promotes next to
// pinned on its first verified exchange with a new-CA leaf. Real TLS on loopback; the appliance
// switches its leaf at the same address, as a reload of :8443 does.

func caSHA256(c pintest.CA) string {
	sum := sha256.Sum256(c.Cert.Raw)
	return hex.EncodeToString(sum[:])
}

// liveOrder is the desired state the box publishes with live as its CA (signed, kind
// swg-agent-trust-v1) and no staged CA: before a rotation, after an abort, after a confirm.
func liveOrder(t *testing.T, b pintest.Bundle, live []byte) domain.DesiredState {
	t.Helper()
	fp, err := trust.FingerprintSHA256(live)
	if err != nil {
		t.Fatal(err)
	}
	ds := sectionsFor(realGateway)
	ds.Trust = pintest.SignTrust(b.Key, domain.TrustPolicy{CAFingerprint: fp, CACertPEM: string(live)})
	return ds
}

// rotationOrder is what the box publishes while newCA is staged (W2-PF11 contract): the live CA
// as before, and trust.next_ca = newCA, signed with kind swg-agent-trust-next-v1.
func rotationOrder(t *testing.T, b pintest.Bundle, live []byte, newCA pintest.CA) domain.DesiredState {
	t.Helper()
	ds := liveOrder(t, b, live)
	next := pintest.SignTrustNext(b.Key, domain.NextCAPolicy{CACertPEM: string(newCA.PEM), CASHA256: caSHA256(newCA)})
	ds.Trust.NextCA = &next
	return ds
}

func pinnedCA(t *testing.T) string {
	t.Helper()
	p, err := identity.NewStore().LoadPin(context.Background())
	if err != nil {
		t.Fatalf("pin: %v", err)
	}
	return p.CASHA256
}

// tickRefused runs one reconcile cycle and requires that the TLS handshake failed: no request
// carrying the token reached the server. (Once itself returns nil when it has a last-good desired
// state: offline, it keeps enforcing it.)
func tickRefused(t *testing.T, g *agentRig, f *fakeAppliance) {
	t.Helper()
	before, _ := f.counts()
	acks := len(f.acks)
	_ = g.app.Reconciler.Once(context.Background())
	if after, _ := f.counts(); after != before || len(f.acks) != acks {
		t.Fatalf("a request reached the server (fetches %d -> %d, acks %d -> %d)", before, after, acks, len(f.acks))
	}
}

// The whole sequence: old leaf, staged order received, old leaf still accepted (also after a
// restart), confirm (new leaf, live order now the new CA), promoted, old leaf refused; an attacker's
// leaf refused at every step; the token and the box key survive; the ack carries
// pinned_ca_sha256 / next_ca_sha256 at each stage.
func TestCARotationSequence(t *testing.T) {
	b := pintest.New(t, "")
	newCA := pintest.NewCA(t, "Rotated Appliance CA")
	attacker := pintest.NewCA(t, "Attacker CA")
	oldLeaf, newLeaf, evilLeaf := b.CA.ServerCert(t), newCA.ServerCert(t), attacker.ServerCert(t)
	box := newFakeAppliance(t, &oldLeaf)
	box.serve(liveOrder(t, b, b.CAPEM))
	g := enrolledAgent(t, box.srv.URL, &b, b.CAPEM)
	bundleCAPath := g.caPath

	g.tick(t) // 1. before the rotation: old leaf
	if ack := box.lastAck(t); ack.PinnedCASHA256 != b.Pin.CASHA256 || ack.NextCASHA256 != "" {
		t.Fatalf("ack before: pinned=%q next=%q", ack.PinnedCASHA256, ack.NextCASHA256)
	}
	box.useCert(evilLeaf)
	tickRefused(t, g, box)
	box.useCert(oldLeaf)

	box.serve(rotationOrder(t, b, b.CAPEM, newCA)) // 2. the box stages the new CA
	g.tick(t)
	ack := box.lastAck(t)
	if len(ack.Refused) != 0 {
		t.Fatalf("the signed next CA was refused: %v", ack.Refused)
	}
	if ack.PinnedCASHA256 != b.Pin.CASHA256 || ack.NextCASHA256 != caSHA256(newCA) {
		t.Fatalf("ack staged: pinned=%q next=%q", ack.PinnedCASHA256, ack.NextCASHA256)
	}
	if got := pinnedCA(t); got != b.Pin.CASHA256 {
		t.Fatalf("the pin moved to %s on the order; it must wait for a new-CA leaf", got)
	}
	// The live order is the pinned CA: the agent writes it as appliance-ca.crt as it always did,
	// so the path may change, but the file holds the pinned CA until the promotion.
	if st, _ := state.Load(); certFromFile(st.CACertPath, b.Pin.CASHA256) == nil {
		t.Fatalf("ca_cert_path %s (bundle %s) no longer holds the pinned CA before the promotion", st.CACertPath, bundleCAPath)
	}

	g.tick(t)               // 3. old leaf still accepted
	g, err := startAgent(t) // 4. service restart mid-transition
	if err != nil {
		t.Fatal(err)
	}
	g.tick(t)
	box.useCert(evilLeaf)
	tickRefused(t, g, box)

	box.serve(liveOrder(t, b, newCA.PEM)) // 5. confirm: the new CA is live, :8443 re-issued
	box.useCert(newLeaf)
	g.tick(t)
	if got := pinnedCA(t); got != caSHA256(newCA) {
		t.Fatalf("not promoted after a verified new-CA exchange: pinned %s", got)
	}
	st, _ := state.Load()
	if raw, err := os.ReadFile(st.CACertPath); err != nil || strings.TrimSpace(string(raw)) != strings.TrimSpace(string(newCA.PEM)) {
		t.Fatalf("ca_cert_path %s does not hold the new CA (%v)", st.CACertPath, err)
	}
	g.tick(t)
	if ack := box.lastAck(t); ack.PinnedCASHA256 != caSHA256(newCA) || ack.NextCASHA256 != "" || len(ack.Refused) != 0 {
		t.Fatalf("ack after: pinned=%q next=%q refused=%v", ack.PinnedCASHA256, ack.NextCASHA256, ack.Refused)
	}

	box.useCert(oldLeaf) // 6. the old CA is no longer trusted for :8443
	tickRefused(t, g, box)
	box.useCert(evilLeaf)
	tickRefused(t, g, box)
	box.useCert(newLeaf)
	g.tick(t)

	g, err = startAgent(t) // 7. after a restart: same
	if err != nil {
		t.Fatal(err)
	}
	g.tick(t)
	box.useCert(oldLeaf)
	tickRefused(t, g, box)

	id, _ := g.app.Store.Load(context.Background())
	p, _ := g.app.Store.LoadPin(context.Background())
	if id.DeviceToken != "tok" || id.DeviceID != "dev-1" || p.BoxKeySHA256 != b.Pin.BoxKeySHA256 {
		t.Fatalf("token or box key changed: %+v / %s", id, p.BoxKeySHA256)
	}
}

// The box confirmed before the PC received the staged CA (it was off during staging): :8443 now
// presents a leaf the PC does not trust, and the live order for the new CA, even signed and even
// over plain HTTP, is never taken as "trust instead". The PC keeps reporting its old pinned CA, so
// the console shows "needs re-enrolment (the appliance CA changed)".
func TestCARotationMissedWhileOff(t *testing.T) {
	b := pintest.New(t, "")
	newCA := pintest.NewCA(t, "Rotated Appliance CA")
	newLeaf := newCA.ServerCert(t)
	box := newFakeAppliance(t, &newLeaf)
	box.serve(liveOrder(t, b, newCA.PEM))
	g := enrolledAgent(t, box.srv.URL, &b, b.CAPEM)
	tickRefused(t, g, box)

	on8010 := newFakeAppliance(t, nil)
	on8010.serve(liveOrder(t, b, newCA.PEM))
	if err := g.app.Store.SetServer(context.Background(), on8010.srv.URL); err != nil {
		t.Fatal(err)
	}
	g, err := startAgent(t)
	if err != nil {
		t.Fatal(err)
	}
	g.tick(t)
	ack := on8010.lastAck(t)
	if !hasAll(ack.Refused, "ca:not_pinned") || ack.PinnedCASHA256 != b.Pin.CASHA256 || ack.NextCASHA256 != "" {
		t.Fatalf("ack refused=%v pinned=%q next=%q", ack.Refused, ack.PinnedCASHA256, ack.NextCASHA256)
	}
	if got := pinnedCA(t); got != b.Pin.CASHA256 {
		t.Fatalf("pinned %s: a trust-instead order moved the pin", got)
	}
	if err := g.app.Store.SetServer(context.Background(), box.srv.URL); err != nil {
		t.Fatal(err)
	}
	g, err = startAgent(t)
	if err != nil {
		t.Fatal(err)
	}
	tickRefused(t, g, box)
}

// A signed live order for a CA that is neither pinned nor staged is refused on the pinned channel
// too: no next CA from it, the pin does not move (round 1's immediate repin cannot come back).
func TestTrustInsteadOrderIsRefused(t *testing.T) {
	b := pintest.New(t, "")
	newCA := pintest.NewCA(t, "Other CA")
	oldLeaf, newLeaf := b.CA.ServerCert(t), newCA.ServerCert(t)
	box := newFakeAppliance(t, &oldLeaf)
	box.serve(liveOrder(t, b, newCA.PEM))
	g := enrolledAgent(t, box.srv.URL, &b, b.CAPEM)
	g.tick(t)
	if ack := box.lastAck(t); !hasAll(ack.Refused, "ca:not_pinned") {
		t.Fatalf("refused=%v", ack.Refused)
	}
	if _, err := os.Stat(trust.NextCAPath()); err == nil {
		t.Fatal("a next CA came from a trust-instead order")
	}
	g, err := startAgent(t)
	if err != nil {
		t.Fatal(err)
	}
	box.useCert(newLeaf)
	tickRefused(t, g, box)
}

// The 5-second probe and the first-tick revert in the middle of a rotation. Tick 1 on plain HTTP
// takes the signed next CA; the move to the https address signed by the box key probes a new-CA
// leaf (trusted as the next CA). When the first report there fails, the agent goes back and the
// pin is NOT promoted; when it succeeds, the pin is promoted.
func TestCARotationAcrossAMigration(t *testing.T) {
	for _, ackFails := range []bool{true, false} {
		name := "first report succeeds"
		if ackFails {
			name = "first report fails: revert"
		}
		t.Run(name, func(t *testing.T) {
			b := pintest.New(t, "")
			newCA := pintest.NewCA(t, "Rotated Appliance CA")
			newLeaf := newCA.ServerCert(t)
			on8443 := newFakeAppliance(t, &newLeaf)
			on8443.serve(liveOrder(t, b, newCA.PEM))
			on8443.ackFail = ackFails
			on8010 := newFakeAppliance(t, nil)
			order := rotationOrder(t, b, b.CAPEM, newCA)
			order.ControlPlaneURL = on8443.srv.URL
			order.ControlPlaneURLSignature = pintest.SignControlPlaneURL(b.Key, on8443.srv.URL)
			on8010.serve(order)
			g := enrolledAgent(t, on8010.srv.URL, &b, b.CAPEM)

			g.tick(t) // the next CA is taken; the probe of this tick ran before it
			g.tick(t) // the probe now trusts the next CA
			if _, probes := on8443.counts(); probes == 0 {
				t.Fatal("no probe reached the new-CA leaf")
			}
			id, _ := g.app.Store.Load(context.Background())
			if ackFails {
				if id.Server != on8010.srv.URL {
					t.Fatalf("not reverted: server %s", id.Server)
				}
				if got := pinnedCA(t); got != b.Pin.CASHA256 {
					t.Fatalf("promoted on a reverted move: pinned %s", got)
				}
				return
			}
			if id.Server != on8443.srv.URL {
				t.Fatalf("not moved: server %s", id.Server)
			}
			if got := pinnedCA(t); got != caSHA256(newCA) {
				t.Fatalf("pinned %s, want the new CA", got)
			}
		})
	}
}

// Review P2: same-tick signed next_ca and signed address move. The move probes a leaf of the
// pinned CA (no next needed); Apply stages the next CA and rebuilds the live client; the first
// ack fails and undo restores the pre-stage client. Later ticks see the same next CA and do not
// rebuild. After confirm, the new leaf must verify on the next tick without a service restart.
func TestCARotationSurvivesMigrateRevert(t *testing.T) {
	b := pintest.New(t, "")
	newCA := pintest.NewCA(t, "Rotated Appliance CA")
	oldLeaf := b.CA.ServerCert(t)
	before := newFakeAppliance(t, &oldLeaf)
	afterLeaf := b.CA.ServerCert(t)
	after := newFakeAppliance(t, &afterLeaf)
	after.ackFail = true
	after.serve(rotationOrder(t, b, b.CAPEM, newCA))

	order := rotationOrder(t, b, b.CAPEM, newCA)
	order.ControlPlaneURL = after.srv.URL
	order.ControlPlaneURLSignature = pintest.SignControlPlaneURL(b.Key, after.srv.URL)
	before.serve(order)
	g := enrolledAgent(t, before.srv.URL, &b, b.CAPEM)

	g.tick(t) // migrate + stage + first-tick revert
	id, _ := g.app.Store.Load(context.Background())
	if id.Server != before.srv.URL {
		t.Fatalf("not reverted: server %s", id.Server)
	}
	if got := pinnedCA(t); got != b.Pin.CASHA256 {
		t.Fatalf("promoted on a reverted move: pinned %s", got)
	}
	p, _ := g.app.Store.LoadPin(context.Background())
	if p.NextCASHA256() != caSHA256(newCA) {
		t.Fatalf("next CA not held after revert: %q", p.NextCASHA256())
	}

	// Later ticks: same next CA, no address move. stageNextCA is a no-op (same sum).
	before.serve(rotationOrder(t, b, b.CAPEM, newCA))
	g.tick(t)
	g.tick(t)

	before.serve(liveOrder(t, b, newCA.PEM)) // confirm
	before.useCert(newCA.ServerCert(t))
	g.tick(t) // must accept the new leaf without a restart
	if got := pinnedCA(t); got != caSHA256(newCA) {
		t.Fatalf("not promoted after confirm following a migrate revert: pinned %s", got)
	}
}

// Review P2 reverse: abort in the same tick as a migrate whose first report fails. Undo restores
// a client built while the next CA was still staged. After the abort the pin holds none; that
// restored client must not keep trusting the dropped CA.
func TestAbortThenMigrateRevertDropsNextCATrust(t *testing.T) {
	b := pintest.New(t, "")
	newCA := pintest.NewCA(t, "Rotated Appliance CA")
	oldLeaf := b.CA.ServerCert(t)
	before := newFakeAppliance(t, &oldLeaf)
	before.serve(rotationOrder(t, b, b.CAPEM, newCA))
	g := enrolledAgent(t, before.srv.URL, &b, b.CAPEM)
	g.tick(t) // stage the next CA
	if p, _ := g.app.Store.LoadPin(context.Background()); p.NextCASHA256() != caSHA256(newCA) {
		t.Fatalf("next CA not staged: %q", p.NextCASHA256())
	}

	afterLeaf := b.CA.ServerCert(t)
	after := newFakeAppliance(t, &afterLeaf)
	after.ackFail = true
	after.serve(liveOrder(t, b, b.CAPEM))

	abort := liveOrder(t, b, b.CAPEM) // signed pinned CA, no next_ca
	abort.ControlPlaneURL = after.srv.URL
	abort.ControlPlaneURLSignature = pintest.SignControlPlaneURL(b.Key, after.srv.URL)
	before.serve(abort)
	g.tick(t) // migrate (prev trusts next) + abort + first-tick revert

	id, _ := g.app.Store.Load(context.Background())
	if id.Server != before.srv.URL {
		t.Fatalf("not reverted: server %s", id.Server)
	}
	p, _ := g.app.Store.LoadPin(context.Background())
	if p.NextCAPEM != "" {
		t.Fatalf("abort did not clear the next CA: %q", p.NextCASHA256())
	}

	before.serve(liveOrder(t, b, b.CAPEM))
	before.useCert(newCA.ServerCert(t))
	tickRefused(t, g, before) // must not trust the dropped CA
}

// An unsigned next_ca, one signed by another key, and one signed with the trust-instead kind give
// no next CA: a new-CA leaf stays refused.
func TestUnsignedNextCAGivesNoNextCA(t *testing.T) {
	for _, how := range []string{"unsigned", "another key", "trust-instead kind"} {
		t.Run(how, func(t *testing.T) {
			b := pintest.New(t, "")
			newCA := pintest.NewCA(t, "Rotated Appliance CA")
			oldLeaf, newLeaf := b.CA.ServerCert(t), newCA.ServerCert(t)
			box := newFakeAppliance(t, &oldLeaf)
			order := rotationOrder(t, b, b.CAPEM, newCA)
			n := *order.Trust.NextCA
			switch how {
			case "unsigned":
				n.Signature = ""
			case "another key":
				n = pintest.SignTrustNext(pintest.New(t, "").Key, n)
			default:
				n.Signature = pintest.Sign(b.Key, pin.TrustMessage(n.CACertPEM, ""))
			}
			order.Trust.NextCA = &n
			box.serve(order)
			g := enrolledAgent(t, box.srv.URL, &b, b.CAPEM)
			g.tick(t)
			ack := box.lastAck(t)
			if !hasAll(ack.Refused, "ca_next:unsigned") && !hasAll(ack.Refused, "ca_next:bad_signature") {
				t.Fatalf("refused=%v", ack.Refused)
			}
			if ack.NextCASHA256 != "" {
				t.Fatalf("next_ca_sha256=%q", ack.NextCASHA256)
			}
			g, err := startAgent(t)
			if err != nil {
				t.Fatal(err)
			}
			box.useCert(newLeaf)
			tickRefused(t, g, box)
			if got := pinnedCA(t); got != b.Pin.CASHA256 {
				t.Fatalf("pinned %s", got)
			}
		})
	}
}

// An agent whose pin is lost never gets a next CA, even from a correctly signed order.
func TestLostPinGetsNoNextCA(t *testing.T) {
	b := pintest.New(t, "")
	newCA := pintest.NewCA(t, "Rotated Appliance CA")
	oldLeaf, newLeaf := b.CA.ServerCert(t), newCA.ServerCert(t)
	box := newFakeAppliance(t, &oldLeaf)
	box.serve(rotationOrder(t, b, b.CAPEM, newCA))
	enrolState(t, box.srv.URL, nil, b.CAPEM)
	markPinnedWithout(t, b, nil)
	g, err := startAgent(t)
	if err != nil {
		t.Fatal(err)
	}
	g.tick(t)
	if ack := box.lastAck(t); !hasAll(ack.Refused, "ca_next:no_pin") || ack.PinnedCASHA256 != "" {
		t.Fatalf("refused=%v pinned=%q", ack.Refused, ack.PinnedCASHA256)
	}
	if _, err := os.Stat(trust.NextCAPath()); err == nil {
		t.Fatal("a next CA file was written for a lost pin")
	}
	g, err = startAgent(t)
	if err != nil {
		t.Fatal(err)
	}
	box.useCert(newLeaf)
	tickRefused(t, g, box)
}

// Only CAs the agent installed itself leave the trust store: never the bundle CA (the installer's),
// the previous pinned CA after a second rotation, a staged CA replaced by another, a staged CA
// dropped because the box went back (abort: a signed live order for the pinned CA, no next_ca).
// An unsigned answer without next_ca does not abort.
func TestCARotationRemovesOnlyWhatTheAgentInstalled(t *testing.T) {
	b := pintest.New(t, "")
	ca1, ca2, ca3, ca4 := pintest.NewCA(t, "CA 1"), pintest.NewCA(t, "CA 2"), pintest.NewCA(t, "CA 3"), pintest.NewCA(t, "CA 4")
	oldLeaf := b.CA.ServerCert(t)
	box := newFakeAppliance(t, &oldLeaf)
	box.serve(liveOrder(t, b, b.CAPEM))
	g := enrolledAgent(t, box.srv.URL, &b, b.CAPEM)
	var removed []string
	g.app.trust.Uninstall = func(caPEM []byte) error {
		sum, err := pin.CertSHA256(caPEM)
		if err != nil {
			t.Fatalf("removed something that is not a certificate: %v", err)
		}
		removed = append(removed, sum)
		return nil
	}
	live := b.CAPEM
	rotate := func(to pintest.CA) {
		t.Helper()
		box.serve(rotationOrder(t, b, live, to))
		g.tick(t)
		box.serve(liveOrder(t, b, to.PEM))
		box.useCert(to.ServerCert(t))
		g.tick(t)
		if got := pinnedCA(t); got != caSHA256(to) {
			t.Fatalf("not promoted to %s: pinned %s", caSHA256(to), got)
		}
		live = to.PEM
	}

	rotate(ca1)
	if len(removed) != 0 {
		t.Fatalf("the bundle CA (put there by the installer) was removed: %v", removed)
	}
	rotate(ca2)
	if len(removed) != 1 || removed[0] != caSHA256(ca1) {
		t.Fatalf("after the second rotation removed=%v, want only CA 1", removed)
	}

	box.serve(rotationOrder(t, b, live, ca3))
	g.tick(t)
	box.serve(rotationOrder(t, b, live, ca4)) // the box staged another CA instead
	g.tick(t)
	if len(removed) != 2 || removed[1] != caSHA256(ca3) {
		t.Fatalf("replaced staged CA: removed=%v", removed)
	}
	unsigned := liveOrder(t, b, live)
	unsigned.Trust.Signature = ""
	box.serve(unsigned) // no next_ca, but not signed: not an abort
	g.tick(t)
	if len(removed) != 2 {
		t.Fatalf("an unsigned answer dropped the staged CA: removed=%v", removed)
	}
	box.serve(liveOrder(t, b, live)) // the box went back to its CA: abort
	g.tick(t)
	if len(removed) != 3 || removed[2] != caSHA256(ca4) {
		t.Fatalf("aborted rotation: removed=%v", removed)
	}
	if _, err := os.Stat(trust.NextCAPath()); !os.IsNotExist(err) {
		t.Fatal("the next CA file is still there after the abort")
	}
	if got := pinnedCA(t); got != caSHA256(ca2) {
		t.Fatalf("pinned %s after the abort, want CA 2", got)
	}
	box.useCert(ca4.ServerCert(t)) // the dropped CA is no longer trusted
	tickRefused(t, g, box)
}
