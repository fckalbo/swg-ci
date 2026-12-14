package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The shared vector. These literals are copied from the agent's own test,
// pilot-connector/internal/pin/pin_test.go (the same ones are in
// sidecar/tests/test_pilot_software_signing.py): messages produced by Python's
// json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=True) and signatures by a
// TEST-ONLY Ed25519 key (seed = sha256("amastan-w2q-test-vector-only")). If the stub's bytes
// differ from the agent's by one byte, the signatures below do not verify.
const (
	vectorPubPEM = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAp/s9gyE0uDhW5Mo+K1QYtHoJgSBgDqll1oDtauRE8u0=
-----END PUBLIC KEY-----`
	vectorPubSHA256 = "bbaad1b9b800adf31772d7f8f74e5bf1155d0a296249861e6473f74f7d09b750"
	vectorCA        = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"

	vectorTrustMsg        = `{"ca_cert_pem":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n","kind":"swg-agent-trust-v1"}`
	vectorTrustSig        = "qN/si7Tdk/xpPjYALDxXyoiOaKze14K5ce19NV3ctzs4Cep+ZXRNJu/yPK20P3CHzPg+BR5D6kM7N5b8VtPoBQ=="
	vectorControlPlaneURL = "https://203.0.113.50:8443"
	vectorControlPlaneMsg = `{"control_plane_url":"https://203.0.113.50:8443","kind":"swg-agent-control-plane-v1"}`
	vectorControlPlaneSig = "OnwWKspCFAzLCB6AWOleYZQfbVnOVWGc0zty2DXTuf+ncjyLEax4zPFMIUIWMNO3VHuvS1fshEyTvtvMImpmDw=="
)

var vectorSoftware = []struct {
	name, version, url, sha256 string
	args                       []string
	msg, sig                   string
}{
	{
		"chrome", "131.0.6778.86", "/pilot/packages/chrome/131.0.6778.86", strings.Repeat("ab", 32), nil,
		`{"args":[],"kind":"swg-agent-software-v1","name":"chrome","sha256":"abababababababababababababababababababababababababababababababab","url":"/pilot/packages/chrome/131.0.6778.86","version":"131.0.6778.86"}`,
		"bnmC/CzXRoJEiRwe4L+l6Ka0ELdcGuPRpsNZ7Nz1sAVQzYBcOwwQCdSmlnlLkmGbU56AXVDBb7LQNorZTcZ4Ag==",
	},
	{
		"x\"\\\n\t\b\f\r\x01\x7fé\U0001F600<>&/", "1", "/u", "00", []string{"/qn", "a b"},
		`{"args":["/qn","a b"],"kind":"swg-agent-software-v1","name":"x\"\\\n\t\b\f\r\u0001\u007f\u00e9\ud83d\ude00<>&/","sha256":"00","url":"/u","version":"1"}`,
		"Mxx9wZnijc6W+MHa1L/CjOmLGjiSHTNL7rGIXLdmbMB15UBn7vS09d7adqwJCbpKNxqLQrA7UzmITrBsecEICA==",
	},
}

func vectorKey(t *testing.T) ed25519.PublicKey {
	t.Helper()
	block, _ := pem.Decode([]byte(vectorPubPEM))
	if block == nil {
		t.Fatal("vector key: no PEM")
	}
	if got := hexSHA256(block.Bytes); got != vectorPubSHA256 {
		t.Fatalf("vector key hash %s, the agent's test pins %s", got, vectorPubSHA256)
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return parsed.(ed25519.PublicKey)
}

func mustVerify(t *testing.T, what string, pub ed25519.PublicKey, msg []byte, wantMsg, sigB64 string) {
	t.Helper()
	if string(msg) != wantMsg {
		t.Fatalf("%s bytes\n got %s\nwant %s", what, msg, wantMsg)
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pub, msg, sig) {
		t.Fatalf("%s: the sidecar's signature does not verify over the stub's bytes", what)
	}
}

// TestSignedBytesMatchTheAgentVector: same messages, byte for byte, as the agent verifies.
func TestSignedBytesMatchTheAgentVector(t *testing.T) {
	pub := vectorKey(t)
	for _, v := range vectorSoftware {
		mustVerify(t, "software "+v.version, pub, softwareMessage(v.name, v.version, v.url, v.sha256, v.args), v.msg, v.sig)
	}
	mustVerify(t, "trust", pub, trustMessage(vectorCA), vectorTrustMsg, vectorTrustSig)
	mustVerify(t, "control plane", pub, controlPlaneMessage(vectorControlPlaneURL), vectorControlPlaneMsg, vectorControlPlaneSig)
}

// A nil and an empty args list are the same message (the agent normalises nil to []).
func TestSoftwareArgsNilIsEmpty(t *testing.T) {
	a := softwareMessage("n", "1", "/u", "00", nil)
	b := softwareMessage("n", "1", "/u", "00", []string{})
	if !bytes.Equal(a, b) {
		t.Fatalf("%s != %s", a, b)
	}
}

func TestSignB64RoundTrip(t *testing.T) {
	app, err := newAppliance("F002 unit test CA")
	if err != nil {
		t.Fatal(err)
	}
	msg := controlPlaneMessage("https://127.0.0.1:18443")
	sig, err := base64.StdEncoding.DecodeString(signB64(app.boxKey, msg))
	if err != nil || len(sig) != ed25519.SignatureSize {
		t.Fatalf("signature: %v len %d", err, len(sig))
	}
	if !ed25519.Verify(app.boxKey.Public().(ed25519.PublicKey), msg, sig) {
		t.Fatal("own signature does not verify")
	}
}

func TestCanonSubcommand(t *testing.T) {
	in := strings.NewReader(`{"kind":"control_plane","url":"https://203.0.113.50:8443"}` + "\n" +
		`{"kind":"trust","pem":"-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"}` + "\n" +
		`{"kind":"software","name":"chrome","version":"131.0.6778.86","url":"/pilot/packages/chrome/131.0.6778.86","sha256":"` + strings.Repeat("ab", 32) + `"}` + "\n")
	var out bytes.Buffer
	if err := cmdCanon(in, &out); err != nil {
		t.Fatal(err)
	}
	want := []string{vectorControlPlaneMsg, vectorTrustMsg, vectorSoftware[0].msg}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != len(want) {
		t.Fatalf("lines: %q", lines)
	}
	for i, line := range lines {
		raw, err := hex.DecodeString(line)
		if err != nil || string(raw) != want[i] {
			t.Fatalf("line %d: %s (%v)", i, raw, err)
		}
	}
}

// TestVectorIsTheAgentsOwn: the literals above are the ones in the agent's own test file, as it
// is in this tree. Skipped when the module is built outside the repository.
func TestVectorIsTheAgentsOwn(t *testing.T) {
	path := filepath.Join("..", "..", "pilot-connector", "internal", "pin", "pin_test.go")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("agent test not in this tree: %v", err)
	}
	src := string(raw)
	lits := []string{vectorPubPEM, vectorPubSHA256, vectorTrustMsg, vectorTrustSig, vectorControlPlaneURL, vectorControlPlaneMsg, vectorControlPlaneSig}
	for _, v := range vectorSoftware {
		lits = append(lits, v.msg, v.sig)
	}
	for _, lit := range lits {
		if !strings.Contains(src, lit) {
			t.Fatalf("not in %s (the shared vector changed?):\n%s", path, lit)
		}
	}
}
