package pin_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
)

// Shared vector: the same literals are in sidecar/tests/test_pilot_software_signing.py, produced
// by Python's json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=True) and a TEST-ONLY
// Ed25519 key (seed = sha256("amastan-w2q-test-vector-only")).
const (
	vectorPubPEM = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAp/s9gyE0uDhW5Mo+K1QYtHoJgSBgDqll1oDtauRE8u0=
-----END PUBLIC KEY-----`
	vectorPubSHA256 = "bbaad1b9b800adf31772d7f8f74e5bf1155d0a296249861e6473f74f7d09b750"
	vectorCA        = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
)

var vector = []struct {
	pkg domain.SoftwareBrowser
	msg string
	sig string
}{
	{
		domain.SoftwareBrowser{ID: "chrome", Version: "131.0.6778.86", URL: "/pilot/packages/chrome/131.0.6778.86", SHA256: strings.Repeat("ab", 32)},
		`{"args":[],"kind":"swg-agent-software-v1","name":"chrome","sha256":"abababababababababababababababababababababababababababababababab","url":"/pilot/packages/chrome/131.0.6778.86","version":"131.0.6778.86"}`,
		"bnmC/CzXRoJEiRwe4L+l6Ka0ELdcGuPRpsNZ7Nz1sAVQzYBcOwwQCdSmlnlLkmGbU56AXVDBb7LQNorZTcZ4Ag==",
	},
	{
		domain.SoftwareBrowser{ID: "x\"\\\n\t\b\f\r\x01\x7fé\U0001F600<>&/", Version: "1", URL: "/u", SHA256: "00", Args: []string{"/qn", "a b"}},
		`{"args":["/qn","a b"],"kind":"swg-agent-software-v1","name":"x\"\\\n\t\b\f\r\u0001\u007f\u00e9\ud83d\ude00<>&/","sha256":"00","url":"/u","version":"1"}`,
		"Mxx9wZnijc6W+MHa1L/CjOmLGjiSHTNL7rGIXLdmbMB15UBn7vS09d7adqwJCbpKNxqLQrA7UzmITrBsecEICA==",
	},
}

const (
	vectorTrustMsg        = `{"ca_cert_pem":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n","kind":"swg-agent-trust-v1"}`
	vectorTrustSig        = "qN/si7Tdk/xpPjYALDxXyoiOaKze14K5ce19NV3ctzs4Cep+ZXRNJu/yPK20P3CHzPg+BR5D6kM7N5b8VtPoBQ=="
	vectorControlPlaneURL = "https://203.0.113.50:8443"
	vectorControlPlaneMsg = `{"control_plane_url":"https://203.0.113.50:8443","kind":"swg-agent-control-plane-v1"}`
	vectorControlPlaneSig = "OnwWKspCFAzLCB6AWOleYZQfbVnOVWGc0zty2DXTuf+ncjyLEax4zPFMIUIWMNO3VHuvS1fshEyTvtvMImpmDw=="

	// F-115 / F-130 v2-form shared vectors (same literals in sidecar/tests/test_pilot_software_signing.py).
	vectorFreshIssuedAt = "2026-12-18T12:00:00Z"
	vectorFreshSoftMsg  = `{"args":[],"counter":1,"issued_at":"2026-12-18T12:00:00Z","kind":"swg-agent-software-v2","name":"chrome","sha256":"abababababababababababababababababababababababababababababababab","url":"/pilot/packages/chrome/131.0.6778.86","version":"131.0.6778.86"}`
	vectorFreshSoftSig  = "eoEKJOcVFZmG08eqLGXu6J8YXWs2MzAAgVSfNVw4GpPMFS88E45KKx8oQyhNlJ1lL3ItYfj1QfH0tpF8PKGnDw=="
	vectorFreshTrustMsg = `{"ca_cert_pem":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n","counter":1,"issued_at":"2026-12-18T12:00:00Z","kind":"swg-agent-trust-v2"}`
	vectorFreshTrustSig = "KHPHz1acER6dAcBZVIW3khv5pympmH3TD8yHtB3qAH93D2RZUGB0JkF9roGFboSLS0WQnbgyraW4/hxQOa0zCQ=="
	vectorFreshNextMsg  = `{"ca_cert_pem":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n","counter":1,"issued_at":"2026-12-18T12:00:00Z","kind":"swg-agent-trust-next-v2"}`
	vectorFreshNextSig  = "P+otuPpEgrm4fyejcxi567HlCsgFLJqyibuBr1Muaj1ZpZ21WA9IyqwlW/SZ/qryG2EM/nsuYg3qu21yi0y3Bg=="
	vectorFreshCPMsg    = `{"control_plane_url":"https://203.0.113.50:8443","counter":1,"host":"203.0.113.50","issued_at":"2026-12-18T12:00:00Z","kind":"swg-agent-control-plane-v2","port":"8443"}`
	vectorFreshCPSig    = "odF3c6APTNl59a2LicsZIOnffRxTJCp0lI69mGmSFWR9KL+3vZq+69905rINF4l9BpU586RN069FxSU5mDmoAg=="
)

// vectorPin is a pin holding the vector key (the CA hash is irrelevant to signatures).
func vectorPin(t *testing.T) pin.Pin {
	t.Helper()
	p, err := pin.FromBundle(pintest.CAPEM(t, "vector"), []byte(vectorPubPEM), pin.SourceEnrol)
	if err != nil {
		t.Fatal(err)
	}
	if p.BoxKeySHA256 != vectorPubSHA256 {
		t.Fatalf("box key hash %s, sidecar computes %s", p.BoxKeySHA256, vectorPubSHA256)
	}
	return p
}

func TestCanonicalBytesMatchTheSidecar(t *testing.T) {
	p := vectorPin(t)
	for _, v := range vector {
		if got := string(pin.SoftwareMessage(v.pkg)); got != v.msg {
			t.Fatalf("software message\n got %s\nwant %s", got, v.msg)
		}
		if err := p.VerifySoftware(withSig(v.pkg, v.sig)); err != nil {
			t.Fatalf("sidecar signature does not verify: %v", err)
		}
	}
	if got := string(pin.TrustMessage(vectorCA, "")); got != vectorTrustMsg {
		t.Fatalf("trust message\n got %s\nwant %s", got, vectorTrustMsg)
	}
	if err := p.VerifyTrust(domain.TrustPolicy{CACertPEM: vectorCA, Signature: vectorTrustSig}); err != nil {
		t.Fatalf("sidecar trust signature does not verify: %v", err)
	}
	if got := string(pin.ControlPlaneMessage(vectorControlPlaneURL)); got != vectorControlPlaneMsg {
		t.Fatalf("control-plane message\n got %s\nwant %s", got, vectorControlPlaneMsg)
	}
	if err := p.VerifyControlPlaneURL(vectorControlPlaneURL, vectorControlPlaneSig, ""); err != nil {
		t.Fatalf("sidecar control-plane signature does not verify: %v", err)
	}
}

func TestFreshFormVectorsMatchTheSidecar(t *testing.T) {
	p := vectorPin(t)
	pkg := domain.SoftwareBrowser{
		ID: "chrome", Version: "131.0.6778.86", URL: "/pilot/packages/chrome/131.0.6778.86",
		SHA256: strings.Repeat("ab", 32), Counter: 1, IssuedAt: vectorFreshIssuedAt,
		SignatureV2: vectorFreshSoftSig,
	}
	if got := string(pin.SoftwareMessageV2(pkg)); got != vectorFreshSoftMsg {
		t.Fatalf("fresh software\n got %s\nwant %s", got, vectorFreshSoftMsg)
	}
	if err := p.VerifySoftware(pkg); err != nil {
		t.Fatal(err)
	}
	// A v1 signature must never verify as the v2 message (and the reverse).
	cross := pkg
	cross.SignatureV2 = vector[0].sig
	if got := refusalCode(p.VerifySoftware(cross)); got != "software:chrome:bad_signature" {
		t.Fatalf("v1 software signature must not verify as v2, got %q", got)
	}
	legacyOnly := withSig(pkg, vector[0].sig)
	legacyOnly.SignatureV2 = ""
	legacyOnly.Counter = 0
	legacyOnly.IssuedAt = ""
	if err := p.VerifySoftware(legacyOnly); err != nil {
		t.Fatalf("legacy v1 vector must still verify: %v", err)
	}
	fresh := pin.Freshness{Counter: 1, IssuedAt: vectorFreshIssuedAt}
	if got := string(pin.TrustMessageV2(vectorCA, "", fresh)); got != vectorFreshTrustMsg {
		t.Fatalf("fresh trust\n got %s\nwant %s", got, vectorFreshTrustMsg)
	}
	if err := p.VerifyTrust(domain.TrustPolicy{CACertPEM: vectorCA, SignatureV2: vectorFreshTrustSig, Counter: 1, IssuedAt: vectorFreshIssuedAt}); err != nil {
		t.Fatal(err)
	}
	if got := string(pin.TrustNextMessageV2(vectorCA, "", fresh)); got != vectorFreshNextMsg {
		t.Fatalf("fresh trust-next\n got %s\nwant %s", got, vectorFreshNextMsg)
	}
	if err := p.VerifyTrustNext(domain.NextCAPolicy{CACertPEM: vectorCA, SignatureV2: vectorFreshNextSig, Counter: 1, IssuedAt: vectorFreshIssuedAt}); err != nil {
		t.Fatal(err)
	}
	if got := string(pin.ControlPlaneMessageV2(vectorControlPlaneURL, fresh)); got != vectorFreshCPMsg {
		t.Fatalf("fresh control-plane\n got %s\nwant %s", got, vectorFreshCPMsg)
	}
	if err := p.VerifyControlPlaneURL(vectorControlPlaneURL, "", vectorFreshCPSig, fresh); err != nil {
		t.Fatal(err)
	}
}

func withSig(pkg domain.SoftwareBrowser, sig string) domain.SoftwareBrowser {
	pkg.Signature = sig
	return pkg
}

func refusalCode(err error) string {
	var r *pin.Refusal
	if errors.As(err, &r) {
		return r.Code
	}
	return ""
}

func TestVerifySoftware(t *testing.T) {
	b := pintest.New(t, "")
	other := pintest.New(t, "")
	pkg := domain.SoftwareBrowser{ID: "Chrome", Version: "1", URL: "/pilot/packages/chrome/1", SHA256: strings.Repeat("ab", 32)}
	if err := b.Pin.VerifySoftware(pintest.SignSoftware(b.Key, pkg)); err != nil {
		t.Fatalf("good signature refused: %v", err)
	}
	malformed := pintest.SignSoftware(b.Key, pkg)
	malformed.Signature = base64.StdEncoding.EncodeToString([]byte("short"))
	cases := []struct {
		want string
		pkg  domain.SoftwareBrowser
	}{
		{"software:chrome:unsigned", pkg},
		{"software:chrome:bad_signature", pintest.SignSoftware(other.Key, pkg)},
		{"software:chrome:bad_signature", malformed},
	}
	for _, c := range cases {
		if got := refusalCode(b.Pin.VerifySoftware(c.pkg)); got != c.want {
			t.Fatalf("want %q got %q", c.want, got)
		}
	}
}

func TestVerifyTrustRefusesAnotherKey(t *testing.T) {
	b := pintest.New(t, "")
	other := pintest.New(t, "")
	ca := domain.TrustPolicy{CACertPEM: string(pintest.CAPEM(t, "Attacker CA"))}
	if got := refusalCode(b.Pin.VerifyTrust(pintest.SignTrust(other.Key, ca))); got != "ca:bad_signature" {
		t.Fatalf("got %q", got)
	}
	if got := refusalCode(b.Pin.VerifyTrust(ca)); got != "ca:unsigned" {
		t.Fatalf("got %q", got)
	}
	if err := b.Pin.VerifyTrust(pintest.SignTrust(b.Key, ca)); err != nil {
		t.Fatal(err)
	}
}

func TestFromBundleDirAndMatchEnrol(t *testing.T) {
	dir := t.TempDir()
	b := pintest.New(t, dir)
	p, err := pin.FromBundleDir(dir, pin.SourceEnrol)
	if err != nil {
		t.Fatal(err)
	}
	if p.CASHA256 != b.Pin.CASHA256 || p.BoxKeySHA256 != b.Pin.BoxKeySHA256 || p.Validate() != nil {
		t.Fatalf("pin=%+v", p)
	}
	if err := p.MatchEnrol(strings.ToUpper(p.CASHA256), p.BoxKeySHA256); err != nil {
		t.Fatalf("case must not matter: %v", err)
	}
	for _, c := range [][2]string{{"", p.BoxKeySHA256}, {p.CASHA256, ""}, {strings.Repeat("0", 64), p.BoxKeySHA256}, {p.CASHA256, strings.Repeat("0", 64)}} {
		if err := p.MatchEnrol(c[0], c[1]); err == nil {
			t.Fatalf("mismatch accepted: %v", c)
		}
	}
}

func TestFromBundleRefusesWrongFiles(t *testing.T) {
	dir := t.TempDir()
	b := pintest.New(t, dir)
	if _, err := pin.FromBundle(b.BoxKeyPEM, b.BoxKeyPEM, pin.SourceEnrol); err == nil {
		t.Fatal("a key is not a CA")
	}
	if _, err := pin.FromBundle(b.CAPEM, b.CAPEM, pin.SourceEnrol); err == nil {
		t.Fatal("a certificate is not a box key")
	}
	// An ECDSA key is not the Ed25519 box key.
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ecKey := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	if _, err := pin.FromBundle(b.CAPEM, ecKey, pin.SourceEnrol); err == nil || !strings.Contains(err.Error(), "Ed25519") {
		t.Fatalf("a non-Ed25519 key must be refused as such: %v", err)
	}
	if err := os.Remove(filepath.Join(dir, pin.BundleBoxKeyFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := pin.FromBundleDir(dir, pin.SourceEnrol); err == nil || !strings.Contains(err.Error(), pin.BundleBoxKeyFile) {
		t.Fatalf("missing key file must be named: %v", err)
	}
}

// W2-PF15: next CA staging and promotion keep the box key; promotion marks the CA agent-installed.
func TestNextCAAndPromote(t *testing.T) {
	b := pintest.New(t, "")
	next := pintest.NewCA(t, "Rotated CA")
	if _, err := b.Pin.Promote(); err == nil {
		t.Fatal("promoted without a next CA")
	}
	staged, err := b.Pin.WithNextCA(next.PEM)
	if err != nil || staged.CASHA256 != b.Pin.CASHA256 || staged.Validate() != nil {
		t.Fatalf("staged=%+v err=%v", staged, err)
	}
	sum, _ := pin.CertSHA256(next.PEM)
	if staged.NextCASHA256() != sum {
		t.Fatalf("next sum %s want %s", staged.NextCASHA256(), sum)
	}
	p, err := staged.Promote()
	if err != nil || p.CASHA256 != sum || p.NextCAPEM != "" || !p.CAInstalledByAgent || p.BoxKeySHA256 != b.Pin.BoxKeySHA256 {
		t.Fatalf("promoted=%+v err=%v", p, err)
	}
	if _, err := b.Pin.WithNextCA([]byte("not a certificate")); err == nil {
		t.Fatal("garbage staged")
	}
	broken := b.Pin
	broken.NextCAPEM = "not a certificate"
	if broken.Validate() == nil {
		t.Fatal("a pin with a broken next CA validated")
	}
}
