package update

// Review P1 (PR #276): the sidecar verifies the licence signature over the canonical JSON of the
// parsed payload (verify.py _canonical_payload_bytes). The host probe must not accept a token whose
// raw payload is signed but is not that canonical form: the sidecar would reject it.

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// mintRawToken signs exactly body (no re-encoding) as an SWG-LIC-v2 token.
func mintRawToken(priv ed25519.PrivateKey, kid string, body []byte) string {
	hdr, _ := json.Marshal(map[string]any{"alg": "Ed25519", "kid": kid, "typ": "SWG-LIC"})
	return "SWG-LIC-v2." + b64(hdr) + "." + b64(body) + "." + b64(ed25519.Sign(priv, body))
}

func installLicenceToken(t *testing.T, root, tok string) {
	t.Helper()
	writeProbeFile(t, filepath.Join(root, "etc/amastan/swg-license.key"), tok+"\n", 0o640)
}

func licenceTimes() (issued, expires int64) {
	now := time.Now().Unix()
	return now - 60, now + 86400*365
}

func TestLicenceRefusesNonCanonicalPayload(t *testing.T) {
	iat, exp := licenceTimes()
	core := fmt.Sprintf(`"expires_at":%d,"issued_at":%d,"lic_id":"lic-test"`, exp, iat)
	for name, body := range map[string]string{
		"spaces":            fmt.Sprintf(`{"expires_at": %d, "issued_at": %d, "lic_id": "lic-test"}`, exp, iat),
		"unsorted_keys":     fmt.Sprintf(`{"lic_id":"lic-test","issued_at":%d,"expires_at":%d}`, iat, exp),
		"raw_utf8":          `{"customer_name":"Société",` + core + `}`,
		"uppercase_escape":  `{"customer_name":"Soci\u00E9t\u00e9",` + core + `}`,
		"go_html_escape":    `{"customer_name":"A \u0026 B",` + core + `}`,
		"duplicate_key":     `{` + core + `,"lic_id":"lic-other"}`,
		"float_number":      `{` + core + `,"max_users":25.0}`,
		"exponent_number":   `{` + core + `,"max_users":2.5e1}`,
		"negative_zero":     `{` + core + `,"max_tenants":-0}`,
		"trailing_newline":  `{` + core + "}\n",
		"leading_space":     ` {` + core + `}`,
		"not_an_object":     `["lic-test"]`,
		"lone_surrogate":    `{"customer_name":"\ud800",` + core + `}`,
		"invalid_utf8":      "{\"customer_name\":\"\xff\"," + core + "}",
		"unescaped_del_7f":  "{\"customer_name\":\"a\x7fb\"," + core + "}",
		"unescaped_control": "{\"customer_name\":\"a\tb\"," + core + "}",
	} {
		t.Run(name, func(t *testing.T) {
			root, priv := communityLicenceRoot(t)
			installLicenceToken(t, root, mintRawToken(priv, testLicenceKid, []byte(body)))
			if ok, detail := DefaultDeps().LicenceOK(); ok {
				t.Fatalf("non-canonical payload %q accepted (%s); the sidecar verifies the canonical form and would reject it", body, detail)
			}
		})
	}
}

// Canonical payloads with escapes, as Python writes them, still pass.
func TestLicenceAcceptsCanonicalEscapedPayload(t *testing.T) {
	iat, exp := licenceTimes()
	body := fmt.Sprintf(`{"customer_name":"Soci\u00e9t\u00e9 \"X\" \\ \ud83d\ude00 \u007f\t<&>","expires_at":%d,"issued_at":%d,"lic_id":"lic-test","pack_type":"community_standard"}`, exp, iat)
	canon, _, err := canonicalLicencePayload([]byte(body))
	if err != nil || string(canon) != body {
		t.Fatalf("canonical form of a Python-canonical payload changed:\n got %s\nwant %s (err=%v)", canon, body, err)
	}
	root, priv := communityLicenceRoot(t)
	installLicenceToken(t, root, mintRawToken(priv, testLicenceKid, []byte(body)))
	if ok, detail := DefaultDeps().LicenceOK(); !ok {
		t.Fatalf("canonical payload refused: %s", detail)
	}
}

// A token minted by the vendor tool (throwaway key) passes the host probe.
func TestLicenceAcceptsVendorToolToken(t *testing.T) {
	tool, err := filepath.Abs("../../../tools/vendor-licensing/amastan_license.py")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(tool); err != nil {
		t.Fatalf("vendor tool: %v", err)
	}
	py, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not installed")
	}
	if out, err := exec.Command(py, "-I", "-c", "import cryptography").CombinedOutput(); err != nil {
		t.Skipf("python3 cryptography not installed: %s", out)
	}
	root, _ := communityLicenceRoot(t)
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	installKeyring(t, root, testLicenceKid, pub)
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "throwaway_ed25519.pem")
	writeProbeFile(t, keyPath, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), 0o600)
	cmd := exec.Command(py, "-I", tool, "mint", "--key", keyPath, "--ledger", filepath.Join(dir, "ledger.jsonl"),
		"--kid", testLicenceKid, "--customer", "Société Exemple SARL – Tizi", "--customer-id", "cus-0001",
		"--pack", "community-standard")
	cmd.Dir = dir
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("vendor mint: %v: %s", err, stderr.String())
	}
	tok := strings.TrimSpace(string(out))
	if !strings.HasPrefix(tok, "SWG-LIC-v2.") {
		t.Fatalf("vendor mint printed %q", tok)
	}
	installLicenceToken(t, root, tok)
	if ok, detail := DefaultDeps().LicenceOK(); !ok {
		t.Fatalf("vendor-minted token refused: %s", detail)
	}
}
