package software

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
)

// W7 parity row 14 (docs/design/w7-software-sign-v2.md): the OS-bound software signature.
// The plan calls it "signed payload v2"; on the wire it is kind swg-agent-software-v3 in field
// signature_v3 (swg-agent-software-v2 / signature_v2 already name the F-115 freshness form). It
// covers every F-115 field plus os, format and arch (CTO ruling Q4). Each enforcer binds the form
// to its OWN platform: the Windows enforcer (this file) to windows/msi/GOARCH, the Linux one
// (sign_v3_linux_test.go) to linux/deb/GOARCH. Rows are built from JSON, the wire form, so these tests compile before the change.
//
// Tests first: the new-behaviour tests fail before the change; the tests named ...Guard hold the
// old-agent contract and pass before and after.

const kindSoftwareV3 = "swg-agent-software-v3"

// Shared vector (same literals in sidecar/tests/test_w7_software_sign_v2.py), TEST-ONLY key:
// Ed25519 seed = sha256("amastan-w2q-test-vector-only"), as internal/pin/pin_test.go.
const (
	v3VectorPubPEM = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAp/s9gyE0uDhW5Mo+K1QYtHoJgSBgDqll1oDtauRE8u0=
-----END PUBLIC KEY-----`
	v3VectorIssuedAt   = "2026-12-18T12:00:00Z"
	v3VectorMSIPayload = "amastan-w7-v3-vector-msi"
	v3VectorMSIRow     = `{"id":"chrome","version":"131.0.6778.86","url":"/pilot/packages/chrome/131.0.6778.86",` +
		`"sha256":"36138d22fcbcf19e22b4dd6601a7a55d2b08b6bfcfe062aca41dc0bb8b50b212","os":"windows","format":"msi","arch":"amd64",` +
		`"counter":1,"issued_at":"2026-12-18T12:00:00Z",` +
		`"signature_v3":"CvQRSrefWrGKPZkAAO6OPEhuY2FfEweCHvrN6FotKh6unYkDp+mU58B4Nf7twM+q0hWkA2OmM8i7WJIaL9ZDDQ=="}`
	v3VectorDebRow = `{"id":"chrome","version":"131.0.6778.85-1","url":"/pilot/packages/chrome/131.0.6778.85-1.deb",` +
		`"sha256":"7daacd73df6885270d4be6e2f45105338fbfe8cd8a8102e977026d13041e88ce","os":"linux","format":"deb","arch":"amd64",` +
		`"counter":1,"issued_at":"2026-12-18T12:00:00Z",` +
		`"signature_v3":"n2SrF/xsnHK/VWoZoXDxToyFy34QdjRtxuyx8nHes91py2aMjPCU0oznb8ujFszNTgzUyoWlPMZmeH0DIFlyDg=="}`
)

// v3Row is one catalogue row as the appliance sends it.
type v3Row struct {
	ID          string   `json:"id"`
	Version     string   `json:"version"`
	URL         string   `json:"url"`
	SHA256      string   `json:"sha256"`
	Args        []string `json:"args,omitempty"`
	OS          string   `json:"os,omitempty"`
	Format      string   `json:"format,omitempty"`
	Arch        string   `json:"arch,omitempty"`
	Counter     int64    `json:"counter,omitempty"`
	IssuedAt    string   `json:"issued_at,omitempty"`
	Signature   string   `json:"signature,omitempty"`
	SignatureV2 string   `json:"signature_v2,omitempty"`
	SignatureV3 string   `json:"signature_v3,omitempty"`
}

// v3Message is the canonical JSON of the OS-bound form. encoding/json sorts map keys and writes
// these plain-ASCII values exactly as Python's json.dumps(sort_keys=True, separators=(",", ":")).
func v3Message(r v3Row) []byte {
	args := r.Args
	if args == nil {
		args = []string{}
	}
	b, err := json.Marshal(map[string]any{
		"kind": kindSoftwareV3, "name": r.ID, "version": r.Version, "url": r.URL, "sha256": r.SHA256,
		"args": args, "counter": r.Counter, "issued_at": r.IssuedAt, "os": r.OS, "format": r.Format, "arch": r.Arch,
	})
	if err != nil {
		panic(err)
	}
	return b
}

// signRow signs r with the forms named: "v1" (legacy), "v2" (F-115), "v3" (OS-bound).
func signRow(key ed25519.PrivateKey, r v3Row, forms ...string) v3Row {
	legacy := pintest.SignSoftware(key, domain.SoftwareBrowser{
		ID: r.ID, Version: r.Version, URL: r.URL, SHA256: r.SHA256, Args: r.Args, Counter: r.Counter, IssuedAt: r.IssuedAt,
	})
	for _, f := range forms {
		switch f {
		case "v1":
			r.Signature = legacy.Signature
		case "v2":
			r.SignatureV2 = legacy.SignatureV2
		case "v3":
			r.SignatureV3 = base64.StdEncoding.EncodeToString(ed25519.Sign(key, v3Message(r)))
		}
	}
	return r
}

// wire turns a row into what the agent decodes from desired state.
func wire(t *testing.T, r any) domain.SoftwareBrowser {
	t.Helper()
	raw, ok := r.(string)
	if !ok {
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		raw = string(b)
	}
	var pkg domain.SoftwareBrowser
	if err := json.Unmarshal([]byte(raw), &pkg); err != nil {
		t.Fatal(err)
	}
	return pkg
}

// msiRig is a Windows enforcer whose download serves payload and counts; msiexec records.
type msiRig struct {
	e         *Enforcer
	downloads int
	ran       int
}

func newMSIRig(t *testing.T, p pin.Pin, payload []byte) *msiRig {
	t.Helper()
	t.Setenv("PILOT_STATE_DIR", filepath.Join(t.TempDir(), "state")) // F-115 counters
	if err := os.MkdirAll(os.Getenv("PILOT_STATE_DIR"), 0o700); err != nil {
		t.Fatal(err)
	}
	r := &msiRig{}
	r.e = &Enforcer{
		WorkDir: t.TempDir(),
		Pin:     func() (pin.Pin, error) { return p, nil },
		Sleep:   func(time.Duration) {},
		Download: func(_ context.Context, _, _, dest string) error {
			r.downloads++
			return os.WriteFile(dest, payload, 0o600)
		},
		RunMSI: func(context.Context, string) error { r.ran++; return nil },
	}
	return r
}

func vectorPinV3(t *testing.T) pin.Pin {
	t.Helper()
	p, err := pin.FromBundle(pintest.CAPEM(t, "vector"), []byte(v3VectorPubPEM), pin.SourceEnrol)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func payloadRow(id, version, url string, payload []byte, osName, format string) v3Row {
	sum := sha256.Sum256(payload)
	r := v3Row{
		ID: id, Version: version, URL: url, SHA256: hex.EncodeToString(sum[:]),
		OS: osName, Format: format, Counter: 1_800_000_000_000, IssuedAt: v3VectorIssuedAt,
	}
	if osName != "" { // a row from an appliance before the change says none of os, format, arch
		r.Arch = runtime.GOARCH
	}
	return r
}

// ---- the Windows enforcer verifies the OS-bound form ----------------------------------------------

func TestWindowsInstallsTheSharedVectorRowSignedOnlyWithTheOSBoundForm(t *testing.T) {
	r := newMSIRig(t, vectorPinV3(t), []byte(v3VectorMSIPayload))
	if err := r.e.Install(context.Background(), wire(t, v3VectorMSIRow), "tok"); err != nil {
		t.Fatalf("the windows/msi row signed with swg-agent-software-v3 (Python vector) was refused: %v", err)
	}
	if r.downloads != 1 || r.ran != 1 {
		t.Fatalf("want one download and one msiexec, got downloads=%d msiexec=%d", r.downloads, r.ran)
	}
	if got := pin.Counters().Last(kindSoftwareV3); got != 1 {
		t.Fatalf("the OS-bound counter was not recorded under %s (got %d)", kindSoftwareV3, got)
	}
}

func TestWindowsRefusesALinuxRowBeforeTheDownload(t *testing.T) {
	b := pintest.New(t, "")
	payload := []byte("a-deb-that-hashes")
	r := newMSIRig(t, b.Pin, payload)
	// A Linux row carrying every form a Windows agent knows (an appliance bug, or a replay of a
	// row an older appliance signed): the OS-bound form must win and refuse it.
	row := signRow(b.Key, payloadRow("chrome", "131.0.6778.85-1", "/pilot/packages/chrome/131.0.6778.85-1", payload, "linux", "deb"), "v1", "v2", "v3")
	err := r.e.Install(context.Background(), wire(t, row), "tok")
	if r.downloads != 0 || r.ran != 0 {
		t.Fatalf("a linux/deb row reached the download (%d) or msiexec (%d), err=%v", r.downloads, r.ran, err)
	}
	assertRefusal(t, err, "software:chrome:wrong_os")
}

func TestWindowsRefusesALegacyRowOnceTheOSBoundFormWasAccepted(t *testing.T) {
	b := pintest.New(t, "")
	payload := []byte("enterprise-msi")
	r := newMSIRig(t, b.Pin, payload)
	if err := pin.Counters().Accept(kindSoftwareV3, 1_800_000_000_000); err != nil {
		t.Fatal(err)
	}
	// Format downgrade: the same appliance now sends only the forms an old agent knows.
	row := signRow(b.Key, payloadRow("chrome", "131", "/pilot/packages/chrome/131", payload, "windows", "msi"), "v1", "v2")
	err := r.e.Install(context.Background(), wire(t, row), "tok")
	if r.downloads != 0 {
		t.Fatalf("a row without the OS-bound form was downloaded after that form was accepted (err=%v)", err)
	}
	assertRefusal(t, err, "software:chrome:old_form")
}

func TestWindowsRefusesAReplayedOSBoundRowWithAnOlderCounter(t *testing.T) {
	b := pintest.New(t, "")
	payload := []byte("enterprise-msi")
	r := newMSIRig(t, b.Pin, payload)
	if err := pin.Counters().Accept(kindSoftwareV3, 1_800_000_000_001); err != nil {
		t.Fatal(err)
	}
	row := signRow(b.Key, payloadRow("chrome", "131", "/pilot/packages/chrome/131", payload, "windows", "msi"), "v3")
	err := r.e.Install(context.Background(), wire(t, row), "tok")
	if r.downloads != 0 {
		t.Fatalf("a replayed row was downloaded (err=%v)", err)
	}
	assertRefusal(t, err, "software:chrome:stale_counter")
}

func TestWindowsRefusesAnOSBoundRowWhoseOSFieldWasRewritten(t *testing.T) {
	b := pintest.New(t, "")
	payload := []byte("enterprise-msi")
	r := newMSIRig(t, b.Pin, payload)
	// Signed for Linux, the wire field rewritten to windows: the agent builds the message with its
	// own platform, so the signature does not verify.
	row := signRow(b.Key, payloadRow("chrome", "131", "/pilot/packages/chrome/131", payload, "linux", "msi"), "v3")
	row.OS = "windows"
	err := r.e.Install(context.Background(), wire(t, row), "tok")
	if r.downloads != 0 {
		t.Fatalf("downloaded (err=%v)", err)
	}
	assertRefusal(t, err, "software:chrome:bad_signature")
}

func TestWindowsRefusesARowOfAnotherArchitectureBeforeTheDownload(t *testing.T) {
	b := pintest.New(t, "")
	payload := []byte("enterprise-msi")
	r := newMSIRig(t, b.Pin, payload)
	row := payloadRow("chrome", "131", "/pilot/packages/chrome/131", payload, "windows", "msi")
	row.Arch = "riscv64"
	row = signRow(b.Key, row, "v1", "v2", "v3")
	err := r.e.Install(context.Background(), wire(t, row), "tok")
	if r.downloads != 0 {
		t.Fatalf("a row for another CPU architecture was downloaded (err=%v)", err)
	}
	assertRefusal(t, err, "software:chrome:wrong_arch")
}

// ---- old-agent contract (guards: pass before and after the change) ------------------------------

func TestOldFormatWindowsRowStillInstallsGuard(t *testing.T) {
	b := pintest.New(t, "")
	payload := []byte("enterprise-msi")
	r := newMSIRig(t, b.Pin, payload)
	// What an appliance before the change sends (no os, format or signature_v3), to an agent that
	// has never seen the OS-bound form.
	row := signRow(b.Key, payloadRow("chrome", "131", "/pilot/packages/chrome/131", payload, "", ""), "v1", "v2")
	if err := r.e.Install(context.Background(), wire(t, row), "tok"); err != nil {
		t.Fatalf("an old-format row was refused: %v", err)
	}
	if r.ran != 1 {
		t.Fatal("no msiexec")
	}
	if got := pin.Counters().Last(pin.KindSoftwareV2); got != 1_800_000_000_000 {
		t.Fatalf("F-115 counter %d", got)
	}
}

func TestARowWithOnlyTheOSBoundFormNeverReachesTheDownloadOfAnyWindowsAgentGuard(t *testing.T) {
	// The appliance signs a Linux row with the OS-bound form only. An agent before the change does
	// not read signature_v3 and refuses it as unsigned; an agent after it refuses it as wrong_os.
	// Either way: refused before the device token is sent anywhere.
	r := newMSIRig(t, vectorPinV3(t), []byte("x"))
	err := r.e.Install(context.Background(), wire(t, v3VectorDebRow), "tok")
	if err == nil || r.downloads != 0 || r.ran != 0 {
		t.Fatalf("a linux/deb row signed only with the OS-bound form reached a Windows download: err=%v downloads=%d", err, r.downloads)
	}
	var ref *pin.Refusal
	if !errors.As(err, &ref) {
		t.Fatalf("want a refusal code for the ack, got %v", err)
	}
}

func TestV3HelperMatchesThePythonVectorGuard(t *testing.T) {
	// The helper above must write the bytes the sidecar signs, or every test here proves nothing.
	block, _ := pem.Decode([]byte(v3VectorPubPEM))
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range []string{v3VectorMSIRow, v3VectorDebRow} {
		var r v3Row
		if err := json.Unmarshal([]byte(raw), &r); err != nil {
			t.Fatal(err)
		}
		sig, _ := base64.StdEncoding.DecodeString(r.SignatureV3)
		if !ed25519.Verify(pub.(ed25519.PublicKey), v3Message(r), sig) {
			t.Fatalf("test helper v3Message differs from the Python canonical bytes for %s/%s", r.OS, r.Format)
		}
	}
}

func TestDesiredStateWithTheNewFieldsStillDecodesGuard(t *testing.T) {
	b := pintest.New(t, "")
	win := signRow(b.Key, payloadRow("chrome", "131", "/pilot/packages/chrome/131", []byte("m"), "windows", "msi"), "v1", "v2", "v3")
	raw, err := json.Marshal(map[string]any{
		"version":  3,
		"software": map[string]any{"browsers": []v3Row{win}, "available": []any{json.RawMessage(v3VectorDebRow)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var d domain.DesiredState
	if err := json.Unmarshal(raw, &d); err != nil {
		t.Fatalf("an old agent cannot decode desired state with os/format/signature_v3: %v", err)
	}
	got := d.Software.Browsers[0]
	if got.Signature != win.Signature || got.SignatureV2 != win.SignatureV2 || got.Counter != win.Counter {
		t.Fatalf("the old forms changed on the wire: %+v", got)
	}
	if err := b.Pin.VerifySoftware(got); err != nil {
		t.Fatalf("the F-115 signature of a Windows row no longer verifies: %v", err)
	}
}
