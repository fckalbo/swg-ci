package app

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// Acceptance 4 / Review P4: device_token_enc must survive the real CA promotion path
// (stage next_ca → confirm with new :8443 leaf → promoteNextCA), not only SaveCACertPath alone.
func TestPromotePathPreservesDeviceTokenEnc(t *testing.T) {
	b := pintest.New(t, "")
	newCA := pintest.NewCA(t, "Promoted Appliance CA")
	oldLeaf, newLeaf := b.CA.ServerCert(t), newCA.ServerCert(t)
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
		enc = []byte{0xde, 0xad, 0xbe, 0xef, 0x01}
		st.DeviceTokenEnc = enc
		if err := state.Save(st); err != nil {
			t.Fatal(err)
		}
	}

	box.serve(rotationOrder(t, b, b.CAPEM, newCA))
	g.tick(t)
	if got := pinnedCA(t); got != b.Pin.CASHA256 {
		t.Fatalf("pin moved before promotion: %s", got)
	}

	box.serve(liveOrder(t, b, newCA.PEM))
	box.useCert(newLeaf)
	g.tick(t)
	if got := pinnedCA(t); got != caSHA256(newCA) {
		t.Fatalf("not promoted after verified new-CA exchange: pinned %s", got)
	}

	loaded, err := state.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(loaded.DeviceTokenEnc, enc) {
		t.Fatalf("device_token_enc wiped during real CA promotion path: %+v", loaded)
	}
	if loaded.DeviceID != "dev-1" {
		t.Fatalf("device_id wiped: %+v", loaded)
	}
	raw, err := os.ReadFile(loaded.CACertPath)
	if err != nil || string(bytes.TrimSpace(raw)) != string(bytes.TrimSpace(newCA.PEM)) {
		t.Fatalf("ca_cert_path %q does not hold the promoted CA (%v)", loaded.CACertPath, err)
	}
}

// Narrow unit check kept: SaveCACertPath alone must not wipe device_token_enc (promotion step).
func TestPromoteSaveCACertPathPreservesDeviceTokenEnc(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PILOT_STATE_DIR", dir)

	enc := []byte{0xde, 0xad, 0xbe, 0xef, 0x01}
	f := state.File{
		DeviceID:       "dev-promote-1",
		DeviceTokenEnc: enc,
		Server:         "https://192.0.2.9:8443",
	}
	if err := state.Save(f); err != nil {
		t.Fatal(err)
	}

	newPath := filepath.Join(dir, "appliance-ca.crt")
	if err := os.WriteFile(newPath, []byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := state.SaveCACertPath(newPath); err != nil {
		t.Fatal(err)
	}
	loaded, err := state.Load()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(loaded.DeviceTokenEnc, enc) {
		t.Fatalf("device_token_enc wiped during CA promotion SaveCACertPath: %+v", loaded)
	}
	if loaded.DeviceID != "dev-promote-1" {
		t.Fatalf("device_id wiped: %+v", loaded)
	}
	if loaded.CACertPath != newPath {
		t.Fatalf("ca_cert_path: %q", loaded.CACertPath)
	}
}
