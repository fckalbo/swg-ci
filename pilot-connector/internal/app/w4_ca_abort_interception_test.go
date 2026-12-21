package app

import (
	"bytes"
	"os"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/trust"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// Review P3: when next_ca is cleared (abort), NextInterceptionCAPath must also be removed and
// the staged interception root uninstalled — the counterpart of writeNextInterception.
// device_token_enc must survive.
func TestAbortClearsStagedInterceptionAndPreservesToken(t *testing.T) {
	b := pintest.New(t, "")
	newCA := pintest.NewCA(t, "Next Appliance CA")
	interCA := pintest.NewCA(t, "Next Interception CA")
	oldLeaf := b.CA.ServerCert(t)
	box := newFakeAppliance(t, &oldLeaf)
	box.serve(liveOrder(t, b, b.CAPEM))
	g := enrolledAgent(t, box.srv.URL, &b, b.CAPEM)

	// Where the token is protected at rest (Windows DPAPI; Linux key file, W7-LINUX P1a) the
	// enrolled agent already holds a real device_token_enc, and that one must survive. Elsewhere
	// an opaque value kept next to the clear token must.
	st, err := state.Load()
	if err != nil {
		t.Fatal(err)
	}
	enc := st.DeviceTokenEnc
	if len(enc) == 0 {
		enc = []byte{0xca, 0xfe, 0xba, 0xbe, 0x02}
		st.DeviceTokenEnc = enc
		if err := state.Save(st); err != nil {
			t.Fatal(err)
		}
	}

	var removed []string
	g.app.trust.Uninstall = func(caPEM []byte) error {
		sum, err := pin.CertSHA256(caPEM)
		if err != nil {
			t.Fatalf("removed something that is not a certificate: %v", err)
		}
		removed = append(removed, sum)
		return nil
	}

	order := liveOrder(t, b, b.CAPEM)
	next := pintest.SignTrustNext(b.Key, domain.NextCAPolicy{
		CACertPEM:         string(newCA.PEM),
		CASHA256:          caSHA256(newCA),
		InterceptionCAPEM: string(interCA.PEM),
	})
	order.Trust.NextCA = &next
	box.serve(order)
	g.tick(t)

	if _, err := os.Stat(trust.NextCAPath()); err != nil {
		t.Fatalf("expected staged next appliance CA file: %v", err)
	}
	if _, err := os.Stat(trust.NextInterceptionCAPath()); err != nil {
		t.Fatalf("expected staged next interception CA file: %v", err)
	}

	box.serve(liveOrder(t, b, b.CAPEM)) // abort: signed pinned CA, no next_ca
	g.tick(t)

	if _, err := os.Stat(trust.NextCAPath()); !os.IsNotExist(err) {
		t.Fatal("next appliance CA file still present after abort")
	}
	if _, err := os.Stat(trust.NextInterceptionCAPath()); !os.IsNotExist(err) {
		t.Fatal("next interception CA file still present after abort")
	}
	foundInter := false
	for _, sum := range removed {
		if sum == caSHA256(interCA) {
			foundInter = true
			break
		}
	}
	if !foundInter {
		t.Fatalf("staged interception CA was not uninstalled on abort: removed=%v want %s", removed, caSHA256(interCA))
	}

	loaded, err := state.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(loaded.DeviceTokenEnc, enc) {
		t.Fatalf("device_token_enc changed on abort: %+v", loaded)
	}
	if got := pinnedCA(t); got != b.Pin.CASHA256 {
		t.Fatalf("pinned CA moved on abort: got %s want %s", got, b.Pin.CASHA256)
	}
}
