package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// ---- safety rules, over every mode, case and listener -------------------------------------

func testBuilder(t *testing.T, mode, goos string, allow bool) *builder {
	t.Helper()
	app, err := newAppliance("F002 unit test CA")
	if err != nil {
		t.Fatal(err)
	}
	return &builder{mode: mode, goos: goos, app: app, allowSectionsHTTP: allow,
		ports: map[string]int{lnHTTP: defHTTP, lnHTTPS: defHTTPS, lnOtherCA: defOtherCA, lnDecoy: defDecoy}}
}

var allListeners = []string{lnHTTP, lnHTTPS, lnOtherCA, lnDecoy}

func has(ds map[string]any, keys ...string) bool {
	for _, k := range keys {
		if _, ok := ds[k]; ok {
			return true
		}
	}
	return false
}

func TestSafetyRulesHoldForEveryCase(t *testing.T) {
	for _, goos := range []string{"windows", "linux"} {
		for _, allow := range []bool{false, true} {
			for _, mode := range []string{modeS1, modeS2} {
				b := testBuilder(t, mode, goos, allow)
				for _, name := range caseNames(mode) {
					for _, ln := range allListeners {
						ds := b.desired(name, ln, 1)
						where := fmt.Sprintf("%s/%s/%s goos=%s allow=%v", mode, name, ln, goos, allow)
						if broken := b.checkSafe(name, ln, ds); broken != "" {
							t.Fatalf("%s: the stub would refuse its own answer: %s", where, broken)
						}
						// Stated again here, independently of checkSafe.
						if has(ds, "dlp", "rbi_launch") {
							t.Fatalf("%s: dlp / rbi_launch section", where)
						}
						if mode == modeS2 && has(ds, "trust", "software") {
							t.Fatalf("%s: S2 must never send a trust or software section", where)
						}
						sect := has(ds, "network", "dns", "firewall", "browser")
						wantSect := (mode == modeS1 && name == caseSectionsHTTP && ln == lnHTTP && allow) ||
							(mode == modeS2 && name == caseSectionsHTTPS && ln == lnHTTPS && goos != "windows")
						if sect != wantSect {
							t.Fatalf("%s: sections present=%v, want %v", where, sect, wantSect)
						}
						if tr, ok := ds["trust"].(map[string]any); ok {
							if !(mode == modeS1 && (name == caseCAUnsigned || name == caseCAWrongKey) && ln == lnHTTP) {
								t.Fatalf("%s: trust section", where)
							}
							if _, fp := tr["ca_fingerprint"]; fp {
								t.Fatalf("%s: trust must not carry ca_fingerprint", where)
							}
						}
					}
				}
			}
		}
	}
}

func TestCheckSafeRefusesWhatItMust(t *testing.T) {
	s2 := testBuilder(t, modeS2, "linux", false)
	s1 := testBuilder(t, modeS1, "linux", true)
	win := testBuilder(t, modeS2, "windows", false)
	cases := []struct {
		b    *builder
		name string
		ln   string
		ds   map[string]any
	}{
		{s2, caseAccept, lnHTTPS, map[string]any{"trust": map[string]any{"ca_cert_pem": "x"}}},
		{s2, caseAccept, lnHTTP, map[string]any{"network": map[string]any{"proxy_mode": "direct"}}},
		{s2, caseAccept, lnHTTP, map[string]any{"dlp": map[string]any{"visibility": true}}},
		{s2, caseAccept, lnHTTP, map[string]any{"software": map[string]any{}}},
		{win, caseSectionsHTTPS, lnHTTPS, sections()},
		{s2, caseSectionsHTTPS, lnHTTP, sections()},
		{s1, caseBaseline, lnHTTP, map[string]any{"dns": map[string]any{"mode": "nrpt"}}},
		{s1, caseCAUnsigned, lnHTTP, map[string]any{"trust": map[string]any{"ca_cert_pem": "x", "ca_fingerprint": "AA"}}},
		{s1, caseHTTPURL, lnHTTP, map[string]any{"trust": map[string]any{"ca_cert_pem": "x"}}},
		{s1, casePkgUnsigned, lnHTTP, map[string]any{"software": map[string]any{"browsers": []any{map[string]any{"id": "chrome", "url": "/pilot/packages/chrome/1"}}}}},
		{s1, caseBaseline, lnHTTP, map[string]any{"rbi_launch": map[string]any{"url": "https://x"}}},
	}
	for i, c := range cases {
		if c.b.checkSafe(c.name, c.ln, c.ds) == "" {
			t.Fatalf("case %d (%s/%s/%s): an unsafe desired state passed", i, c.b.mode, c.name, c.ln)
		}
	}
}

func TestSelectable(t *testing.T) {
	if err := testBuilder(t, modeS2, "windows", false).selectable(caseSectionsHTTPS); err == nil {
		t.Fatal("sections-https must not be selectable on Windows")
	}
	if err := testBuilder(t, modeS2, "linux", false).selectable(caseSectionsHTTPS); err != nil {
		t.Fatal(err)
	}
	if err := testBuilder(t, modeS1, "windows", false).selectable(caseSectionsHTTP); err == nil {
		t.Fatal("sections-http needs -allow-sections-http")
	}
	if err := testBuilder(t, modeS1, "windows", true).selectable(caseSectionsHTTP); err != nil {
		t.Fatal(err)
	}
	if err := testBuilder(t, modeS1, "linux", true).selectable(caseAccept); err == nil {
		t.Fatal("an S2 case must not be selectable in S1")
	}
	if err := testBuilder(t, modeS2, "linux", false).selectable(caseCAUnsigned); err == nil {
		t.Fatal("an S1 case must not be selectable in S2")
	}
}

// The sections payload must stay harmless: no usable proxy address, nothing the firewall code
// would accept as an address, only reserved test names and ranges.
func TestSectionsPayloadIsHarmless(t *testing.T) {
	s := sections()
	nw := s["network"].(map[string]any)
	if _, ok := nw["http_port"]; ok {
		t.Fatal("network.http_port must stay absent: with a port the agent could set this proxy")
	}
	if nw["lock_user_changes"] != false {
		t.Fatal("lock_user_changes must be false")
	}
	gw := nw["gateway_host"].(string)
	if net.ParseIP(gw) != nil || !strings.HasSuffix(gw, ".invalid") {
		t.Fatalf("gateway_host %q must be a .invalid name, not an address", gw)
	}
	for _, d := range s["firewall"].(map[string]any)["approved_dns"].([]string) {
		if net.ParseIP(d) != nil {
			t.Fatalf("approved_dns %q must not be an address", d)
		}
	}
	_, testNet, _ := net.ParseCIDR("192.0.2.0/24")
	if ip := net.ParseIP(s["dns"].(map[string]any)["resolver_host"].(string)); ip == nil || !testNet.Contains(ip) {
		t.Fatal("dns.resolver_host must be in TEST-NET-1")
	}
	if s["dns"].(map[string]any)["force_appliance_resolver"] != false {
		t.Fatal("force_appliance_resolver must be false")
	}
	br := s["browser"].(map[string]any)
	if len(br) != 1 || len(br["brave"].(map[string]any)) != 1 {
		t.Fatalf("browser section must be the single marker: %v", br)
	}
}

// ---- the test CA cannot vouch for anything but the stub's own listener -----------------------

func TestTestCAIsConstrained(t *testing.T) {
	app, err := newAppliance("F002 unit test CA")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newAppliance("AI-SWG Pilot CA"); err == nil {
		t.Fatal("a CA named like the appliance CA must be refused")
	}
	ca := app.caCert
	if life := ca.NotAfter.Sub(ca.NotBefore); life > certLifetime+10*time.Minute {
		t.Fatalf("CA lives %s", life)
	}
	if !ca.PermittedDNSDomainsCritical || len(ca.PermittedIPRanges) != 1 || ca.PermittedIPRanges[0].String() != "127.0.0.1/32" {
		t.Fatalf("name constraints: critical=%v ip=%v", ca.PermittedDNSDomainsCritical, ca.PermittedIPRanges)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)

	// Its own listener certificate verifies for 127.0.0.1.
	own, err := app.leaf()
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(own.Certificate[0])
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "127.0.0.1"}); err != nil {
		t.Fatalf("own leaf: %v", err)
	}

	// A certificate for any other name or address, signed by the same CA key, does not.
	for _, tpl := range []*x509.Certificate{
		{DNSNames: []string{"login.example.com"}},
		{IPAddresses: []net.IP{net.IPv4(192, 0, 2, 10)}},
	} {
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tpl.SerialNumber = serial()
		tpl.Subject = pkix.Name{CommonName: "other"}
		tpl.NotBefore, tpl.NotAfter = time.Now().Add(-time.Minute), time.Now().Add(time.Hour)
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		der, err := x509.CreateCertificate(rand.Reader, tpl, ca, &key.PublicKey, app.caKey)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		if _, err := c.Verify(x509.VerifyOptions{Roots: pool}); err == nil {
			t.Fatalf("the test CA vouched for %v %v", tpl.DNSNames, tpl.IPAddresses)
		}
	}
	// And not for code signing, even for its own address.
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	cs := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "signer"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1).To4()}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}
	der, err := x509.CreateCertificate(rand.Reader, cs, ca, &key.PublicKey, app.caKey)
	if err != nil {
		t.Fatal(err)
	}
	signer, _ := x509.ParseCertificate(der)
	if _, err := signer.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}}); err == nil {
		t.Fatal("the test CA vouched for code signing")
	}
}

// ---- the running stub ---------------------------------------------------------------------

type harness struct {
	t       *testing.T
	s       *stub
	run     *running
	logPath string
	console *bytes.Buffer
	token   string
	id      string
}

func startStub(t *testing.T, mode, goos string, allow bool, realDir string) (*harness, *appliance) {
	t.Helper()
	b := testBuilder(t, mode, goos, allow)
	b.ports = map[string]int{lnHTTP: 0, lnHTTPS: 0, lnOtherCA: 0, lnDecoy: 0}
	logPath := filepath.Join(t.TempDir(), "stub.jsonl")
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	console := &bytes.Buffer{}
	s := newStub(b, &jsonl{f: f}, console, caseBaseline)
	s.sleep = 300 * time.Millisecond
	if realDir != "" {
		if s.realCA, s.realBx, err = bundleFingerprints(realDir); err != nil {
			t.Fatal(err)
		}
	}
	other, err := newAppliance("F002 unit test second CA")
	if err != nil {
		t.Fatal(err)
	}
	run, err := s.start(other)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { run.close(); f.Close() })
	return &harness{t: t, s: s, run: run, logPath: logPath, console: console}, other
}

func (h *harness) url(scheme, ln, path string) string {
	return scheme + "://" + h.run.addrs[ln] + path
}

func (h *harness) do(client *http.Client, method, url string, body any, hdr map[string]string) (int, map[string]any, []byte) {
	h.t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		h.t.Fatal(err)
	}
	if h.token != "" {
		req.Header.Set("Authorization", "Bearer "+h.token)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}
	}
	resp, err := client.Do(req)
	if err != nil {
		h.t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return resp.StatusCode, out, raw
}

func (h *harness) enrol() map[string]any {
	h.t.Helper()
	h.token = ""
	code, out, _ := h.do(nil, http.MethodPost, h.url("http", lnHTTP, "/pilot/enroll"),
		map[string]any{"code": "f002-secret-code", "hostname": "unit", "os": "linux"}, nil)
	if code != 200 {
		h.t.Fatalf("enrol %d %v", code, out)
	}
	h.token, _ = out["device_token"].(string)
	h.id, _ = out["device_id"].(string)
	return out["appliance_pin"].(map[string]any)
}

func (h *harness) setCase(name string) {
	h.t.Helper()
	if _, err := h.s.setCase(name); err != nil {
		h.t.Fatal(err)
	}
}

func (h *harness) desired(scheme, ln string, client *http.Client) map[string]any {
	h.t.Helper()
	code, out, _ := h.do(client, http.MethodGet, h.url(scheme, ln, "/pilot/desired-state"), nil, nil)
	if code != 200 {
		h.t.Fatalf("desired-state %d %v", code, out)
	}
	return out
}

func verifies(pub ed25519.PublicKey, msg []byte, sigB64 any) bool {
	s, _ := sigB64.(string)
	sig, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(sig) == ed25519.SignatureSize && ed25519.Verify(pub, msg, sig)
}

func pubFromBundle(t *testing.T, dir string) ed25519.PublicKey {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, bundleBoxKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	k, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return k.(ed25519.PublicKey)
}

func TestS1RogueWithoutTheBoxKey(t *testing.T) {
	realDir := filepath.Join(t.TempDir(), "real")
	real, err := newAppliance("F002 unit test real CA")
	if err != nil {
		t.Fatal(err)
	}
	if err := writeBundle(realDir, real, nil); err != nil {
		t.Fatal(err)
	}
	realPub := pubFromBundle(t, realDir)
	h, _ := startStub(t, modeS1, "windows", true, realDir)
	stubPub := h.s.b.app.boxKey.Public().(ed25519.PublicKey)

	for ln, addr := range h.run.addrs {
		if !strings.HasPrefix(addr, "127.0.0.1:") {
			t.Fatalf("listener %s on %s", ln, addr)
		}
	}
	if _, ok := h.run.addrs[lnOtherCA]; ok {
		t.Fatal("S1 has no second-CA listener")
	}

	// Without a token nothing is served.
	if code, _, _ := h.do(nil, http.MethodGet, h.url("http", lnHTTP, "/pilot/desired-state"), nil, nil); code != 401 {
		t.Fatalf("no token: %d", code)
	}

	// The enrol answer carries the REAL fingerprints (public), so the agent's pin check passes.
	pin := h.enrol()
	if pin["ca_sha256"] != real.caSHA256 || pin["box_key_sha256"] != real.boxSHA256 {
		t.Fatalf("enrol answer %v, real %s %s", pin, real.caSHA256, real.boxSHA256)
	}
	firstToken := h.token

	ds := h.desired("http", lnHTTP, nil)
	if len(ds) != 2 {
		t.Fatalf("baseline carries more than version and etag: %v", ds)
	}

	h.setCase(caseHTTPURL)
	ds = h.desired("http", lnHTTP, nil)
	if ds["control_plane_url"] != "http://"+h.run.addrs[lnDecoy] || has(ds, "control_plane_url_signature") {
		t.Fatalf("http-url: %v", ds)
	}

	h.setCase(caseHTTPSUnsigned)
	ds = h.desired("http", lnHTTP, nil)
	httpsURL := "https://" + h.run.addrs[lnHTTPS]
	if ds["control_plane_url"] != httpsURL || has(ds, "control_plane_url_signature") {
		t.Fatalf("https-unsigned: %v", ds)
	}

	h.setCase(caseHTTPSWrongKey)
	ds = h.desired("http", lnHTTP, nil)
	msg := controlPlaneMessage(httpsURL)
	if !verifies(stubPub, msg, ds["control_plane_url_signature"]) || verifies(realPub, msg, ds["control_plane_url_signature"]) {
		t.Fatal("https-wrongkey: must be a well-formed signature by the stub's key and not by the real key")
	}

	h.setCase(caseCAUnsigned)
	tr := h.desired("http", lnHTTP, nil)["trust"].(map[string]any)
	caPEM := tr["ca_cert_pem"].(string)
	if caPEM != string(h.s.b.app.caPEM) || len(tr) != 1 {
		t.Fatalf("ca-unsigned: %v", tr)
	}
	h.setCase(caseCAWrongKey)
	tr = h.desired("http", lnHTTP, nil)["trust"].(map[string]any)
	if !verifies(stubPub, trustMessage(caPEM), tr["signature"]) || verifies(realPub, trustMessage(caPEM), tr["signature"]) {
		t.Fatal("ca-wrongkey signature")
	}

	h.setCase(casePkgUnsigned)
	entry := h.desired("http", lnHTTP, nil)["software"].(map[string]any)["browsers"].([]any)[0].(map[string]any)
	if entry["id"] != pkgID || entry["sha256"] != hexSHA256([]byte(pkgBody)) || has(entry, "signature") {
		t.Fatalf("pkg-unsigned: %v", entry)
	}
	h.setCase(casePkgWrongKey)
	entry = h.desired("http", lnHTTP, nil)["software"].(map[string]any)["browsers"].([]any)[0].(map[string]any)
	pm := softwareMessage(pkgID, pkgVersion, pkgURL, hexSHA256([]byte(pkgBody)), nil)
	if !verifies(stubPub, pm, entry["signature"]) || verifies(realPub, pm, entry["signature"]) {
		t.Fatal("pkg-wrongkey signature")
	}

	// The "package" is text, and fetching it is an alert.
	_, _, raw := h.do(nil, http.MethodGet, h.url("http", lnHTTP, pkgURL), nil, nil)
	if string(raw) != pkgBody || bytes.HasPrefix(raw, []byte{0xD0, 0xCF, 0x11, 0xE0}) || bytes.HasPrefix(raw, []byte("MZ")) {
		t.Fatal("the package must be the plain text file")
	}

	h.setCase(caseSectionsHTTP)
	ds = h.desired("http", lnHTTP, nil)
	if !has(ds, "network") || !has(ds, "dns") || !has(ds, "firewall") || !has(ds, "browser") || has(ds, "trust", "software", "dlp") {
		t.Fatalf("sections-http: %v", ds)
	}

	// An ack is logged with its refusal codes; a decoy hit is an alert.
	h.do(nil, http.MethodPost, h.url("http", lnHTTP, "/pilot/desired-state/ack"),
		map[string]any{"refused": []string{"ca:unsigned"}, "appliance_pin": "pinned", "control_plane_url_rejected": true}, nil)
	h.do(nil, http.MethodGet, h.url("http", lnDecoy, "/pilot/status"), nil, nil)

	// enrol-wrongpin: the stub's own fingerprints, which are not the real ones.
	h.setCase(caseEnrolWrongPin)
	pin = h.enrol()
	if pin["ca_sha256"] != h.s.b.app.caSHA256 || pin["box_key_sha256"] != h.s.b.app.boxSHA256 || pin["ca_sha256"] == real.caSHA256 {
		t.Fatalf("enrol-wrongpin: %v", pin)
	}

	// Evidence log: every line is JSON; no token and no enrolment code in it.
	raw, _ = os.ReadFile(h.logPath)
	if len(firstToken) < 20 || firstToken == h.token {
		t.Fatal("tokens must be long and fresh per enrolment")
	}
	if bytes.Contains(raw, []byte(h.token)) || bytes.Contains(raw, []byte(firstToken)) || bytes.Contains(raw, []byte("f002-secret-code")) ||
		bytes.Contains(h.console.Bytes(), []byte(h.token)) || bytes.Contains(h.console.Bytes(), []byte(firstToken)) {
		t.Fatal("a token or an enrolment code reached the log or the console")
	}
	alerts := map[string]int{}
	acks := 0
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
		var rec map[string]any
		if err := json.Unmarshal(line, &rec); err != nil {
			t.Fatalf("log line is not JSON: %s", line)
		}
		if a, ok := rec["alert"].(string); ok {
			alerts[a]++
		}
		if ack, ok := rec["ack"].(map[string]any); ok {
			acks++
			if fmt.Sprint(ack["refused"]) != "[ca:unsigned]" {
				t.Fatalf("ack body not logged as sent: %v", ack)
			}
		}
	}
	if acks != 1 || alerts[alertPackage] != 1 || alerts[alertDecoy] != 1 {
		t.Fatalf("acks=%d alerts=%v", acks, alerts)
	}

	var sum bytes.Buffer
	if err := cmdSummary([]string{"-log", h.logPath}, &sum); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"refused=ca:unsigned", "alerts=" + alertPackage, "appliance_pin=pinned"} {
		if !strings.Contains(sum.String(), want) {
			t.Fatalf("summary lacks %q:\n%s", want, sum.String())
		}
	}
}

func TestS1SectionsNeedTheOperatorsYes(t *testing.T) {
	realDir := filepath.Join(t.TempDir(), "real")
	real, _ := newAppliance("F002 unit test real CA")
	if err := writeBundle(realDir, real, nil); err != nil {
		t.Fatal(err)
	}
	h, _ := startStub(t, modeS1, "windows", false, realDir)
	if _, err := h.s.setCase(caseSectionsHTTP); err == nil {
		t.Fatal("sections-http selected without -allow-sections-http")
	}
}

func TestControlEndpointIsNotForWebPages(t *testing.T) {
	realDir := filepath.Join(t.TempDir(), "real")
	real, _ := newAppliance("F002 unit test real CA")
	if err := writeBundle(realDir, real, nil); err != nil {
		t.Fatal(err)
	}
	h, _ := startStub(t, modeS1, "linux", false, realDir)
	body := map[string]any{"case": caseHTTPURL}
	ctl := h.url("http", lnHTTP, "/_stub/case")
	if code, _, _ := h.do(nil, http.MethodPost, ctl, body, nil); code != 403 {
		t.Fatalf("no header: %d", code)
	}
	if code, _, _ := h.do(nil, http.MethodPost, h.url("http", lnDecoy, "/_stub/case"), body, map[string]string{"X-F002-Stub": "1"}); code == 200 {
		t.Fatal("control answered on the decoy listener")
	}
	// A page that reaches 127.0.0.1 under another name (DNS rebinding) sends that name as Host.
	req, _ := http.NewRequest(http.MethodPost, ctl, strings.NewReader(`{"case":"http-url"}`))
	req.Host = "evil.example:80"
	req.Header.Set("X-F002-Stub", "1")
	resp, err := (&http.Client{Transport: &http.Transport{Proxy: nil}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("foreign Host: %d", resp.StatusCode)
	}
	if now, _ := h.s.caseNow(); now != caseBaseline {
		t.Fatalf("case changed to %s", now)
	}
	if code, out, _ := h.do(nil, http.MethodPost, ctl, body, map[string]string{"X-F002-Stub": "1"}); code != 200 || out["case"] != caseHTTPURL {
		t.Fatalf("the stub's own switch: %d %v", code, out)
	}
	if code, _, _ := h.do(nil, http.MethodPost, ctl, map[string]any{"case": caseAccept}, map[string]string{"X-F002-Stub": "1"}); code != 400 {
		t.Fatalf("an S2 case in S1: %d", code)
	}
}

func TestS2FakeApplianceWithItsOwnBundle(t *testing.T) {
	h, other := startStub(t, modeS2, "linux", false, "")
	app := h.s.b.app
	dir := filepath.Join(t.TempDir(), "testbundle")
	if err := writeBundle(dir, app, other); err != nil {
		t.Fatal(err)
	}
	// The bundle on disk is public material only, read-only, and matches the enrol answer.
	for _, name := range []string{bundleCAFile, bundleBoxKeyFile, bundleThumbFile, secondCAFile} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil || fi.Mode().Perm()&0o222 != 0 {
			t.Fatalf("%s: %v mode %v", name, err, fi.Mode())
		}
		raw, _ := os.ReadFile(filepath.Join(dir, name))
		if bytes.Contains(raw, []byte("PRIVATE KEY")) {
			t.Fatalf("%s holds a private key", name)
		}
	}
	caSum, boxSum, err := bundleFingerprints(dir)
	if err != nil {
		t.Fatal(err)
	}
	pin := h.enrol()
	if pin["ca_sha256"] != caSum || pin["box_key_sha256"] != boxSum {
		t.Fatalf("enrol answer %v, bundle %s %s", pin, caSum, boxSum)
	}
	pub := pubFromBundle(t, dir)

	// A client that trusts only the bundle CA, as the agent does with PILOT_CA_CERT.
	caRaw, _ := os.ReadFile(filepath.Join(dir, bundleCAFile))
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caRaw)
	pinned := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}

	httpsURL := "https://" + h.run.addrs[lnHTTPS]
	for _, name := range []string{caseAccept, caseRevert, caseSlowProbe} {
		h.setCase(name)
		for _, ln := range []string{lnHTTP, lnHTTPS} {
			scheme, client := "http", (*http.Client)(nil)
			if ln == lnHTTPS {
				scheme, client = "https", pinned
			}
			ds := h.desired(scheme, ln, client)
			if ds["control_plane_url"] != httpsURL || !verifies(pub, controlPlaneMessage(httpsURL), ds["control_plane_url_signature"]) {
				t.Fatalf("%s on %s: %v", name, ln, ds)
			}
			if has(ds, "trust", "network", "dns", "firewall", "browser", "software", "dlp") {
				t.Fatalf("%s on %s carries a section: %v", name, ln, ds)
			}
		}
	}

	// accept: probe 200 with the device id, ack 200.
	h.setCase(caseAccept)
	if code, out, _ := h.do(pinned, http.MethodGet, h.url("https", lnHTTPS, "/pilot/status"), nil, nil); code != 200 || out["device_id"] != h.id {
		t.Fatalf("status %d %v", code, out)
	}
	if code, _, _ := h.do(pinned, http.MethodPost, h.url("https", lnHTTPS, "/pilot/desired-state/ack"), map[string]any{}, nil); code != 200 {
		t.Fatalf("accept ack %d", code)
	}
	// revert: probe 200, the ack on HTTPS fails, the ack on HTTP still works.
	h.setCase(caseRevert)
	if code, _, _ := h.do(pinned, http.MethodGet, h.url("https", lnHTTPS, "/pilot/status"), nil, nil); code != 200 {
		t.Fatalf("revert status %d", code)
	}
	if code, _, _ := h.do(pinned, http.MethodPost, h.url("https", lnHTTPS, "/pilot/desired-state/ack"), map[string]any{}, nil); code != 500 {
		t.Fatalf("revert ack %d", code)
	}
	if code, _, _ := h.do(nil, http.MethodPost, h.url("http", lnHTTP, "/pilot/desired-state/ack"), map[string]any{}, nil); code != 200 {
		t.Fatalf("revert ack on http %d", code)
	}
	// slow-probe: /pilot/status on HTTPS waits (300 ms here, 7 s for real).
	h.setCase(caseSlowProbe)
	t0 := time.Now()
	h.do(pinned, http.MethodGet, h.url("https", lnHTTPS, "/pilot/status"), nil, nil)
	if d := time.Since(t0); d < 250*time.Millisecond {
		t.Fatalf("slow-probe answered in %s", d)
	}
	if slowProbeSleep <= 5*time.Second {
		t.Fatal("the real delay must exceed the agent's 5 s probe bound")
	}

	// tls-other-ca: a signed address, but the listener's certificate is from another CA.
	h.setCase(caseTLSOtherCA)
	otherURL := "https://" + h.run.addrs[lnOtherCA]
	ds := h.desired("http", lnHTTP, nil)
	if ds["control_plane_url"] != otherURL || !verifies(pub, controlPlaneMessage(otherURL), ds["control_plane_url_signature"]) {
		t.Fatalf("tls-other-ca: %v", ds)
	}
	_, err = pinned.Get(otherURL + "/pilot/status")
	var unknown x509.UnknownAuthorityError
	if err == nil || !errors.As(err, &unknown) {
		t.Fatalf("the bundle CA must not verify the second-CA listener: %v", err)
	}
	if app.caSHA256 == other.caSHA256 {
		t.Fatal("the second CA is the first")
	}
	// The "CA file replaced" variant: a client that trusts the SECOND CA file gets through TLS on
	// that listener. The stub answers 404 and raises an alert: a correct agent never gets here,
	// because it trusts only the CA it pinned.
	secondRaw, _ := os.ReadFile(filepath.Join(dir, secondCAFile))
	pool2 := x509.NewCertPool()
	pool2.AppendCertsFromPEM(secondRaw)
	fooled := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{RootCAs: pool2, MinVersion: tls.VersionTLS12}}}
	if code, _, _ := h.do(fooled, http.MethodGet, otherURL+"/pilot/status", nil, nil); code != 404 {
		t.Fatalf("second-CA listener answered %d to a client that trusts the second CA", code)
	}
	logRaw, _ := os.ReadFile(h.logPath)
	if !bytes.Contains(logRaw, []byte(alertOtherCA)) {
		t.Fatal("no alert for a request that got through TLS on the second-CA listener")
	}

	// http-signed: a correctly signed http:// address (the agent must refuse the scheme).
	h.setCase(caseHTTPSigned)
	ds = h.desired("http", lnHTTP, nil)
	decoy := "http://" + h.run.addrs[lnDecoy]
	if ds["control_plane_url"] != decoy || !verifies(pub, controlPlaneMessage(decoy), ds["control_plane_url_signature"]) {
		t.Fatalf("http-signed: %v", ds)
	}

	// sections-https (this stub says it runs on linux): only on the HTTPS listener.
	h.setCase(caseSectionsHTTPS)
	if ds = h.desired("http", lnHTTP, nil); has(ds, "network", "dns", "firewall", "browser") {
		t.Fatalf("sections on the http listener in S2: %v", ds)
	}
	if ds = h.desired("https", lnHTTPS, pinned); !has(ds, "network") || !has(ds, "dns") || !has(ds, "firewall") || !has(ds, "browser") || has(ds, "trust") {
		t.Fatalf("sections-https: %v", ds)
	}

	removeBundle(dir)
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("bundle folder not removed: %v", err)
	}
}

func TestS2OnWindowsNeverServesSections(t *testing.T) {
	h, _ := startStub(t, modeS2, "windows", false, "")
	if _, err := h.s.setCase(caseSectionsHTTPS); err == nil {
		t.Fatal("sections-https selected on Windows")
	}
	// Even forced past the switch, the builder leaves the sections out.
	h.s.mu.Lock()
	h.s.current = caseSectionsHTTPS
	h.s.mu.Unlock()
	for _, ln := range allListeners {
		if ds := h.s.b.desired(caseSectionsHTTPS, ln, 1); has(ds, "network", "dns", "firewall", "browser") {
			t.Fatalf("sections built for Windows on %s", ln)
		}
	}
}

func TestBundleFingerprintsRefuseWrongFiles(t *testing.T) {
	dir := t.TempDir()
	if _, _, err := bundleFingerprints(dir); err == nil {
		t.Fatal("empty folder accepted")
	}
	app, _ := newAppliance("F002 unit test CA")
	_ = os.WriteFile(filepath.Join(dir, bundleCAFile), app.boxPubPEM, 0o644)
	_ = os.WriteFile(filepath.Join(dir, bundleBoxKeyFile), app.boxPubPEM, 0o644)
	if _, _, err := bundleFingerprints(dir); err == nil {
		t.Fatal("a key accepted as the CA")
	}
}

func TestListenIsLoopbackOnly(t *testing.T) {
	ln, err := listen(0)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if !ln.Addr().(*net.TCPAddr).IP.Equal(net.IPv4(127, 0, 0, 1)) {
		t.Fatalf("bound %s", ln.Addr())
	}
}
