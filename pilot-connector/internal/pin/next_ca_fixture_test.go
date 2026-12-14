package pin_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
)

// W2-PF15 / W2-PF11: testdata/next_ca_order.json is a trust section signed by the box's own code,
// sidecar/app/pilot/software_signing.py sign_trust at fix/w2-proof4-ca-rotation 3b3f887a, with the
// TEST-ONLY vector key (testdata/gen_next_ca_order.py). The agent decodes it into its domain type
// and verifies both orders with the pinned box key, and each signature only as its own kind.
func TestBoxSignedNextCAOrderVerifies(t *testing.T) {
	raw, err := os.ReadFile("testdata/next_ca_order.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx struct {
		BoxPublicKeyPEM string             `json:"box_public_key_pem"`
		Trust           domain.TrustPolicy `json:"trust"`
		Kinds           map[string]string  `json:"kinds"`
	}
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	if fx.Kinds["trust"] != pin.KindTrust || fx.Kinds["next"] != pin.KindTrustNext {
		t.Fatalf("kinds %v; agent %s / %s", fx.Kinds, pin.KindTrust, pin.KindTrustNext)
	}
	p, err := pin.FromBundle([]byte(fx.Trust.CACertPEM), []byte(fx.BoxPublicKeyPEM), pin.SourceEnrol)
	if err != nil {
		t.Fatal(err)
	}
	n := fx.Trust.NextCA
	if n == nil || n.CACertPEM == "" || n.Signature == "" {
		t.Fatalf("no signed next_ca in the box's order: %+v", n)
	}
	if err := p.VerifyTrust(fx.Trust); err != nil {
		t.Fatalf("live order: %v", err)
	}
	if err := p.VerifyTrustNext(*n); err != nil {
		t.Fatalf("next_ca order: %v", err)
	}
	if err := pin.CheckNextCAPEM([]byte(n.CACertPEM)); err != nil {
		t.Fatalf("box-signed next CA failed the CA shape check: %v", err)
	}
	if _, err := p.WithNextCA([]byte(n.CACertPEM)); err != nil {
		t.Fatalf("box-signed next CA refused by WithNextCA: %v", err)
	}
	if sum, err := pin.CertSHA256([]byte(n.CACertPEM)); err != nil || sum != strings.ToLower(n.CASHA256) {
		t.Fatalf("ca_sha256 %s does not match the PEM (%s, %v)", n.CASHA256, sum, err)
	}

	// Cross-kind: the next_ca signature is not a trust-instead order, and the reverse.
	asLive := fx.Trust
	asLive.CACertPEM, asLive.Signature = n.CACertPEM, n.Signature
	if err := p.VerifyTrust(asLive); err == nil {
		t.Fatal("a next_ca signature verified as a trust-instead order")
	}
	if err := p.VerifyTrustNext(domain.NextCAPolicy{CACertPEM: fx.Trust.CACertPEM, Signature: fx.Trust.Signature}); err == nil {
		t.Fatal("a trust signature verified as a next_ca order")
	}
	// One byte of the staged PEM changed: refused.
	tampered := *n
	tampered.CACertPEM = strings.Replace(n.CACertPEM, "\n", "\r\n", 1)
	if err := p.VerifyTrustNext(tampered); err == nil {
		t.Fatal("a changed next_ca verified")
	}
}
