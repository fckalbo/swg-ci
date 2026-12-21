//go:build linux

package linuxagent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// W7-LINUX L1 item 4 (parity row 3): `amastan-agent enroll --server URL --code-file FILE`.
//   - the enrolment code never goes on the command line (other users read argv in /proc);
//   - the appliance pin comes from the bundle and is checked before the code is spent;
//   - the management role and the Admin UI port are refused by comparing the server with the data
//     address the bundle names, not with a literal address (finding ENROLL-GUARD-LITERAL), and by
//     the appliance's answer (only a real enrolment answer from the bundle's appliance is taken).

const testCode = "ENROL-code-7f3a9c21"

type enrolBox struct {
	srv   *httptest.Server
	mu    sync.Mutex
	hits  int
	codes []string
	oses  []string
	other http.Handler // when set, answers instead of the enrolment service
}

func (b *enrolBox) count() int { b.mu.Lock(); defer b.mu.Unlock(); return b.hits }

// answerWith makes the box answer every request with h (Config.Handler is not changed once the
// server runs).
func (b *enrolBox) answerWith(h http.Handler) { b.mu.Lock(); defer b.mu.Unlock(); b.other = h }

// newEnrolBox answers POST /pilot/enroll like the sidecar, naming the bundle's CA and box key.
func newEnrolBox(t *testing.T, bundle pintest.Bundle) *enrolBox {
	t.Helper()
	b := &enrolBox{}
	b.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		b.hits++
		other := b.other
		b.mu.Unlock()
		if other != nil {
			other.ServeHTTP(w, r)
			return
		}
		if r.URL.Path != "/pilot/enroll" || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		var req struct{ Code, Hostname, OS string }
		_ = json.NewDecoder(r.Body).Decode(&req)
		b.mu.Lock()
		b.codes = append(b.codes, req.Code)
		b.oses = append(b.oses, req.OS)
		b.mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"device_id": "dev-9", "device_token": "tok-9", "tenant_id": "global", "status": "active",
			"appliance_pin": map[string]string{"ca_sha256": bundle.Pin.CASHA256, "box_key_sha256": bundle.Pin.BoxKeySHA256},
		})
	}))
	t.Cleanup(b.srv.Close)
	return b
}

func hostPort(t *testing.T, raw string) (string, string) {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	h, p, err := net.SplitHostPort(u.Host)
	if err != nil {
		t.Fatal(err)
	}
	return h, p
}

// enrolRig: a private state dir, a bundle (pin + appliance address) and a code file only the
// owner can read. The enrolment port is the test server's (the guard's :8010 rule is checked on its
// own below, through enrolPort).
type enrolRig struct {
	bundleDir string
	bundle    pintest.Bundle
	codeFile  string
	box       *enrolBox
}

func newEnrolRig(t *testing.T, data, mgmt string) *enrolRig {
	t.Helper()
	t.Setenv("PILOT_STATE_DIR", filepath.Join(t.TempDir(), "amastan-agent"))
	t.Setenv("PILOT_CA_CERT", "")
	identity.ClearProtectorsForTest()
	g := &enrolRig{bundleDir: filepath.Join(t.TempDir(), "bundle")}
	if err := os.Mkdir(g.bundleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(g.bundleDir, 0o755)
	g.bundle = pintest.New(t, g.bundleDir)
	g.box = newEnrolBox(t, g.bundle)
	if data == "" {
		data, _ = hostPort(t, g.box.srv.URL)
	}
	writeAddress(t, g.bundleDir, data, mgmt)
	g.codeFile = filepath.Join(t.TempDir(), "code")
	if err := os.WriteFile(g.codeFile, []byte(testCode+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// The test server is not on :8010: let the guard take its port as the enrolment port.
	_, port := hostPort(t, g.box.srv.URL)
	old := enrolPort
	t.Cleanup(func() { enrolPort = old })
	enrolPort = port
	return g
}

func writeAddress(t *testing.T, dir, data, mgmt string) {
	t.Helper()
	body := map[string]any{"version": 1, "data_address": data}
	if mgmt != "" {
		body["management_address"] = mgmt
	}
	raw, _ := json.Marshal(body)
	if err := os.WriteFile(filepath.Join(dir, ApplianceAddressFile), raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

func run(t *testing.T, stdin string, args ...string) (int, string) {
	t.Helper()
	var out bytes.Buffer
	code := Main(args, strings.NewReader(stdin), &out, &out)
	return code, out.String()
}

func assertNothingSaved(t *testing.T) {
	t.Helper()
	id, _ := identity.NewStore().Load(context.Background())
	if id.DeviceToken != "" || id.DeviceID != "" {
		t.Fatalf("a refused enrolment saved an identity: %+v", id)
	}
	if _, err := identity.NewStore().LoadPin(context.Background()); !errors.Is(err, identity.ErrNoPin) {
		t.Fatalf("a refused enrolment left a pin: %v", err)
	}
}

func TestEnrolFromACodeFilePinsTheBundle(t *testing.T) {
	g := newEnrolRig(t, "", "")
	code, out := run(t, "", "enroll", "--server", g.box.srv.URL, "--code-file", g.codeFile, "--bundle", g.bundleDir)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if !strings.Contains(out, "Enrolled device_id=dev-9") {
		t.Fatalf("output:\n%s", out)
	}
	if strings.Contains(out, testCode) {
		t.Fatalf("the enrolment code was printed:\n%s", out)
	}
	if len(g.box.codes) != 1 || g.box.codes[0] != testCode || g.box.oses[0] != "linux" {
		t.Fatalf("appliance saw codes %q os %q", g.box.codes, g.box.oses)
	}
	id, err := identity.NewStore().Load(context.Background())
	if err != nil || id.DeviceID != "dev-9" || id.DeviceToken != "tok-9" {
		t.Fatalf("identity %+v %v", id, err)
	}
	p, err := identity.NewStore().LoadPin(context.Background())
	if err != nil || p.BoxKeySHA256 != g.bundle.Pin.BoxKeySHA256 || p.Source != pin.SourceEnrol {
		t.Fatalf("pin %+v %v", p, err)
	}
	raw, _ := os.ReadFile(state.Path())
	if bytes.Contains(raw, []byte("tok-9")) {
		t.Fatalf("state.json holds the token in clear:\n%s", raw)
	}
	// The control plane is verified against the bundle CA, kept with the state (the bundle folder
	// of a fleet install may be a temporary copy).
	if id.CACertPath == "" || !strings.HasPrefix(id.CACertPath, state.Dir()) {
		t.Fatalf("ca_cert_path %q, want a copy of the bundle CA in the state dir", id.CACertPath)
	}
	if got, _ := os.ReadFile(id.CACertPath); !bytes.Equal(got, g.bundle.CAPEM) {
		t.Fatal("ca_cert_path does not hold the bundle CA")
	}
	if fi, _ := os.Stat(state.Dir()); fi.Mode().Perm() != 0o700 {
		t.Fatalf("state dir mode %v, want 0700", fi.Mode().Perm())
	}
}

func TestEnrolReadsTheCodeFromStdin(t *testing.T) {
	g := newEnrolRig(t, "", "")
	code, out := run(t, testCode+"\n", "enroll", "--server", g.box.srv.URL, "--code-file", "-", "--bundle", g.bundleDir)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if len(g.box.codes) != 1 || g.box.codes[0] != testCode {
		t.Fatalf("appliance saw %q", g.box.codes)
	}
}

func TestEnrolRefusesTheCodeOnTheCommandLine(t *testing.T) {
	g := newEnrolRig(t, "", "")
	for _, args := range [][]string{
		{"enroll", "--code", testCode, "--server", g.box.srv.URL, "--bundle", g.bundleDir},
		{"enroll", "--code=" + testCode, "--server", g.box.srv.URL, "--bundle", g.bundleDir},
	} {
		code, out := run(t, "", args...)
		if code == 0 || !strings.Contains(out, "--code-file") {
			t.Fatalf("%v: exit %d, want a refusal pointing at --code-file:\n%s", args, code, out)
		}
		if strings.Contains(out, testCode) {
			t.Fatalf("the refused code was echoed:\n%s", out)
		}
	}
	if g.box.count() != 0 {
		t.Fatal("the appliance was contacted with a code from argv")
	}
}

func TestEnrolRefusesACodeFileOthersCanRead(t *testing.T) {
	g := newEnrolRig(t, "", "")
	if err := os.Chmod(g.codeFile, 0o644); err != nil {
		t.Fatal(err)
	}
	code, out := run(t, "", "enroll", "--server", g.box.srv.URL, "--code-file", g.codeFile, "--bundle", g.bundleDir)
	if code == 0 || !strings.Contains(out, "others can read") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if g.box.count() != 0 {
		t.Fatal("the code was sent")
	}
	assertNothingSaved(t)
}

func TestEnrolRefusesTheManagementAddressBeforeTheCodeIsSent(t *testing.T) {
	// The bundle names 203.0.113.10 as data and 203.0.113.9 as management: test addresses, any
	// would do. Nothing listens there; the refusal must come before any connection.
	g := newEnrolRig(t, "203.0.113.10", "203.0.113.9")
	code, out := run(t, "", "enroll", "--server", "http://203.0.113.9:"+enrolPort, "--code-file", g.codeFile, "--bundle", g.bundleDir)
	if code == 0 || !strings.Contains(out, "management address") || !strings.Contains(out, "203.0.113.10") {
		t.Fatalf("exit %d, want a refusal naming the management role and the data address:\n%s", code, out)
	}
	code, out = run(t, "", "enroll", "--server", "http://198.51.100.7:"+enrolPort, "--code-file", g.codeFile, "--bundle", g.bundleDir)
	if code == 0 || !strings.Contains(out, "not this appliance's data address") {
		t.Fatalf("exit %d, want a refusal for a host that is not the data address:\n%s", code, out)
	}
	assertNothingSaved(t)
}

func TestEnrolGuardComparesWithTheBundleNotWithALiteral(t *testing.T) {
	addr := ApplianceAddress{Version: 1, DataAddress: "10.20.30.40", ManagementAddress: "10.20.30.41"}
	if _, err := CheckEnrolServer("http://10.20.30.40:8010", addr); err != nil {
		t.Fatalf("the bundle's data address must be accepted whatever it is: %v", err)
	}
	if _, err := CheckEnrolServer("http://10.20.30.41:8010", addr); err == nil {
		t.Fatal("the bundle's management address on the data port must be refused")
	}
	other := ApplianceAddress{Version: 1, DataAddress: "10.20.30.41"}
	if _, err := CheckEnrolServer("http://10.20.30.41:8010", other); err != nil {
		t.Fatalf("on another appliance that address is the data address: %v", err)
	}
	v6 := ApplianceAddress{Version: 1, DataAddress: "2001:db8::79"}
	if _, err := CheckEnrolServer("http://[2001:DB8:0::79]:8010", v6); err != nil {
		t.Fatalf("an IPv6 data address in another spelling: %v", err)
	}
}

func TestEnrolGuardRefusesTheAdminUIPortTLSAndOtherPorts(t *testing.T) {
	addr := ApplianceAddress{Version: 1, DataAddress: "203.0.113.10"}
	for _, server := range []string{
		"http://203.0.113.10:8080",  // Admin UI
		"https://203.0.113.10:8010", // :8010 is never TLS
		"https://203.0.113.10:8443", // the control plane comes after enrolment
		"http://203.0.113.10",       // :80 is the proxy
		"http://203.0.113.10:8010/admin",
		"http://user@203.0.113.10:8010",
	} {
		if _, err := CheckEnrolServer(server, addr); err == nil {
			t.Errorf("%s must be refused", server)
		}
	}
	got, err := CheckEnrolServer("http://203.0.113.10:8010/", addr)
	if err != nil || got != "http://203.0.113.10:8010" {
		t.Fatalf("data :8010: %q %v", got, err)
	}
}

func TestEnrolRefusesABundleWithoutADataAddress(t *testing.T) {
	g := newEnrolRig(t, "", "")
	_ = os.Remove(filepath.Join(g.bundleDir, ApplianceAddressFile))
	code, out := run(t, "", "enroll", "--server", g.box.srv.URL, "--code-file", g.codeFile, "--bundle", g.bundleDir)
	if code == 0 || !strings.Contains(out, "data address") {
		t.Fatalf("exit %d, a bundle that names no data address cannot check the server:\n%s", code, out)
	}
	if g.box.count() != 0 {
		t.Fatal("the code was sent without the address check")
	}
}

func TestEnrolRefusesATamperedBundleBeforeTheCodeIsSent(t *testing.T) {
	g := newEnrolRig(t, "", "")
	if err := os.Chmod(filepath.Join(g.bundleDir, pin.BundleBoxKeyFile), 0o666); err != nil {
		t.Fatal(err)
	}
	code, out := run(t, "", "enroll", "--server", g.box.srv.URL, "--code-file", g.codeFile, "--bundle", g.bundleDir)
	if code == 0 || g.box.count() != 0 {
		t.Fatalf("exit %d hits %d:\n%s", code, g.box.count(), out)
	}
	if err := os.Chmod(filepath.Join(g.bundleDir, pin.BundleBoxKeyFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(g.bundleDir, ApplianceAddressFile), 0o666); err != nil {
		t.Fatal(err)
	}
	code, out = run(t, "", "enroll", "--server", g.box.srv.URL, "--code-file", g.codeFile, "--bundle", g.bundleDir)
	if code == 0 || g.box.count() != 0 {
		t.Fatalf("a world-writable appliance address was used: exit %d hits %d:\n%s", code, g.box.count(), out)
	}
}

// The appliance's answer: on the data address only the sidecar answers /pilot/enroll. An answer
// that is not an enrolment (the Admin UI's nginx, a redirect, an HTML page) is refused, nothing is
// saved, and a redirect is never followed with the code.
func TestEnrolRefusesAnAnswerThatIsNotTheEnrolmentService(t *testing.T) {
	g := newEnrolRig(t, "", "")
	redirected := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirected++ }))
	t.Cleanup(target.Close)
	for name, h := range map[string]http.HandlerFunc{
		"admin-ui 405": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusMethodNotAllowed)
			_, _ = w.Write([]byte("<html><head><title>405 Not Allowed</title></head><body>nginx</body></html>"))
		},
		"spa 200": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<!doctype html><div id=root></div>"))
		},
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/pilot/enroll", http.StatusPermanentRedirect)
		},
		"json without device": func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		},
	} {
		g.box.answerWith(h)
		code, out := run(t, "", "enroll", "--server", g.box.srv.URL, "--code-file", g.codeFile, "--bundle", g.bundleDir)
		if code == 0 || !strings.Contains(out, "not answer as the appliance's enrolment service") {
			t.Errorf("%s: exit %d:\n%s", name, code, out)
		}
		if strings.Contains(out, testCode) {
			t.Errorf("%s: the code was printed:\n%s", name, out)
		}
		assertNothingSaved(t)
	}
	if redirected != 0 {
		t.Fatal("a redirect was followed with the enrolment code")
	}
}

func TestEnrolAbortsWhenTheApplianceIsNotTheBundles(t *testing.T) {
	g := newEnrolRig(t, "", "")
	other := pintest.New(t, "")
	g.box.answerWith(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"device_id": "dev-9", "device_token": "tok-9",
			"appliance_pin": map[string]string{"ca_sha256": g.bundle.Pin.CASHA256, "box_key_sha256": other.Pin.BoxKeySHA256},
		})
	}))
	code, out := run(t, "", "enroll", "--server", g.box.srv.URL, "--code-file", g.codeFile, "--bundle", g.bundleDir)
	if code == 0 || !strings.Contains(out, "not the bundle key") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	assertNothingSaved(t)
}

func TestEnrolNeverPrintsTheCodeEvenIfTheApplianceEchoesIt(t *testing.T) {
	g := newEnrolRig(t, "", "")
	g.box.answerWith(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Code string }
		_ = json.NewDecoder(r.Body).Decode(&req)
		http.Error(w, `{"detail":"invalid code `+req.Code+`"}`, http.StatusBadRequest)
	}))
	code, out := run(t, "", "enroll", "--server", g.box.srv.URL, "--code-file", g.codeFile, "--bundle", g.bundleDir)
	if code == 0 || strings.Contains(out, testCode) {
		t.Fatalf("exit %d, output must not carry the code:\n%s", code, out)
	}
}

func TestEnrolDefaultsToTheInstalledBundle(t *testing.T) {
	if DefaultBundleDir != "/usr/share/amastan-agent/bundle" {
		t.Fatalf("DefaultBundleDir=%q", DefaultBundleDir)
	}
	if ApplianceAddressFile != "appliance-address.json" {
		t.Fatalf("ApplianceAddressFile=%q", ApplianceAddressFile)
	}
}

// Round 3 (core review P2): enrolment is one step. When the pin cannot be saved after the token,
// the enrolment is reported failed, and no device token may be left live on disk: an identity
// without its pin would load under the weaker never-pinned rule (ErrNoPin, F-002).
//
// The pin is protected with the token's protector (identity.SavePin), so its second use is the pin
// step. At that moment the state folder is swapped for a plain file, so the pin write fails (as
// root too); the folder is put back before the checks.
func TestAFailedEnrolmentLeavesNoLiveToken(t *testing.T) {
	g := newEnrolRig(t, "", "")
	dir := state.Dir()
	away := dir + ".away"
	calls := 0
	identity.SetProtectorsForTest(func(p []byte) ([]byte, error) {
		calls++
		if calls == 2 {
			if err := os.Rename(dir, away); err != nil {
				t.Errorf("fault injection: %v", err)
			} else if err := os.WriteFile(dir, []byte("not a folder"), 0o600); err != nil {
				t.Errorf("fault injection: %v", err)
			}
		}
		return append([]byte("enc:"), p...), nil
	}, func(b []byte) ([]byte, error) { return bytes.TrimPrefix(b, []byte("enc:")), nil })
	t.Cleanup(identity.ClearProtectorsForTest)

	code, out := run(t, "", "enroll", "--server", g.box.srv.URL, "--code-file", g.codeFile, "--bundle", g.bundleDir)

	if fi, err := os.Lstat(away); err == nil && fi.IsDir() {
		if err := os.Remove(dir); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(away, dir); err != nil {
			t.Fatal(err)
		}
	}
	if calls < 2 {
		t.Fatalf("the pin step was never reached (%d protector calls):\n%s", calls, out)
	}
	if code == 0 || strings.Contains(out, "Enrolled device_id=") {
		t.Fatalf("the pin was not saved, yet the enrolment reports success (exit %d):\n%s", code, out)
	}
	raw, _ := os.ReadFile(state.Path())
	var st map[string]any
	_ = json.Unmarshal(raw, &st)
	for _, k := range []string{"device_token_enc", "device_token", "device_id"} {
		if v, ok := st[k]; ok && v != "" {
			t.Errorf("a failed enrolment left %s on disk: state.json %s", k, raw)
		}
	}
	assertNothingSaved(t)
}
