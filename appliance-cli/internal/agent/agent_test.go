package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/breakglass"
)

const testToken = "0123456789abcdef0123456789abcdef"

var testNow = time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

type fixture struct {
	srv     *Server
	h       http.Handler
	dir     string
	mu      sync.Mutex
	names   []string
	nameErr error
	done    chan struct{}
	revoked int
	report  *breakglass.StatusReport
}

func newFixture(t *testing.T, runtimeEnv string) *fixture {
	t.Helper()
	f := &fixture{dir: t.TempDir(), done: make(chan struct{}, 4), report: &breakglass.StatusReport{Summary: "inactive"}}
	envPath := filepath.Join(f.dir, "runtime.env")
	if err := os.WriteFile(envPath, []byte(runtimeEnv), 0o600); err != nil {
		t.Fatal(err)
	}
	f.srv = New(Config{
		Token:      testToken,
		RuntimeEnv: envPath,
		CertPath:   filepath.Join(f.dir, "certs", "admin-ui.crt"),
		Now:        func() time.Time { return testNow },
		SetAdminName: func(name string) error {
			f.mu.Lock()
			f.names = append(f.names, name)
			err := f.nameErr
			f.mu.Unlock()
			f.done <- struct{}{}
			return err
		},
		ProbeHTTPS:  func(host string) bool { return host == "10.0.2.15" },
		SSHStatus:   func(time.Time) (*breakglass.StatusReport, error) { return f.report, nil },
		SSHRevoke:   func() error { f.revoked++; return nil },
		ApplianceID: func() string { return "3f0c6a8e-0000-4000-8000-000000000001" },
	})
	f.h = f.srv.Handler()
	return f
}

func (f *fixture) do(t *testing.T, method, path, body string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set(TokenHeader, testToken)
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestTokenRequired(t *testing.T) {
	f := newFixture(t, "")
	for _, tok := range []string{"", "wrong", testToken + "x"} {
		req := httptest.NewRequest(http.MethodGet, "/health", nil)
		if tok != "" {
			req.Header.Set(TokenHeader, tok)
		}
		rec := httptest.NewRecorder()
		f.h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("token %q: got %d, want 401", tok, rec.Code)
		}
	}
	empty := New(Config{}).Handler()
	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	req.Header.Set(TokenHeader, "")
	rec := httptest.NewRecorder()
	empty.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("agent without a token must refuse; got %d", rec.Code)
	}
}

func TestHealthAndUnknownRoutes(t *testing.T) {
	f := newFixture(t, "")
	code, out := f.do(t, http.MethodGet, "/health", "")
	if code != 200 || out["profile"] != "r1" {
		t.Fatalf("health: %d %v", code, out)
	}
	// The lab network API is not part of the R1 agent.
	for _, p := range []string{"/v1/network/status", "/v1/network/apply", "/v1/interfaces"} {
		if code, _ := f.do(t, http.MethodGet, p, ""); code != http.StatusNotFound {
			t.Fatalf("%s: got %d, want 404", p, code)
		}
	}
	if code, _ := f.do(t, http.MethodPost, "/v1/network/apply", "{}"); code != http.StatusNotFound {
		t.Fatalf("network apply: got %d, want 404", code)
	}
}

func writeCert(t *testing.T, path string, notAfter time.Time, dns []string, ips []net.IP) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "admin-ui"},
		NotBefore:    notAfter.Add(-90 * 24 * time.Hour),
		NotAfter:     notAfter,
		DNSNames:     dns,
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestAdminUIStatus(t *testing.T) {
	f := newFixture(t, "SWG_MGMT_IP=10.0.2.15\nSWG_ADMIN_FQDN=admin.amastan.lab\n")
	writeCert(t, f.srv.cfg.CertPath, testNow.Add(60*24*time.Hour), []string{"admin.amastan.lab"}, []net.IP{net.ParseIP("10.0.2.15")})
	code, out := f.do(t, http.MethodGet, "/v1/admin-ui/status", "")
	if code != 200 {
		t.Fatalf("status: %d %v", code, out)
	}
	want := map[string]any{
		"profile": "r1", "scheme": "https", "https_only": true, "hatch_supported": false,
		"https_serving": true, "https_url": "https://admin.amastan.lab:8443/",
		"admin_name": "admin.amastan.lab", "mgmt_ip": "10.0.2.15",
	}
	for k, v := range want {
		if out[k] != v {
			t.Errorf("%s = %v, want %v", k, out[k], v)
		}
	}
	cert := out["cert"].(map[string]any)
	if cert["present"] != true || cert["source"] != "ca-issued" || cert["health"] != "healthy" || cert["days_left"] != 60.0 {
		t.Errorf("cert = %v", cert)
	}
	if out["hatch_expires_at"] != nil {
		t.Errorf("hatch_expires_at = %v", out["hatch_expires_at"])
	}
}

func TestAdminUIStatusNoNameNoCert(t *testing.T) {
	f := newFixture(t, "SWG_MGMT_IP=10.0.2.15\n")
	_, out := f.do(t, http.MethodGet, "/v1/admin-ui/status", "")
	if out["https_url"] != "https://10.0.2.15:8443/" || out["admin_name"] != "" {
		t.Fatalf("got %v", out)
	}
	if cert := out["cert"].(map[string]any); cert["present"] != false || cert["source"] != "missing" {
		t.Fatalf("cert = %v", cert)
	}
	// A fresh 30-day leaf is healthy; inside the rotator's 21-day band it is not.
	writeCert(t, f.srv.cfg.CertPath, testNow.Add(30*24*time.Hour), nil, []net.IP{net.ParseIP("10.0.2.15")})
	if _, out := f.do(t, http.MethodGet, "/v1/admin-ui/status", ""); out["cert"].(map[string]any)["health"] != "healthy" {
		t.Fatalf("30-day leaf: %v", out["cert"])
	}
	writeCert(t, f.srv.cfg.CertPath, testNow.Add(10*24*time.Hour), nil, []net.IP{net.ParseIP("10.0.2.15")})
	_ = os.WriteFile(filepath.Join(filepath.Dir(f.srv.cfg.CertPath), ".admin-ui-cert-source"), []byte("imported\n"), 0o644)
	_, out = f.do(t, http.MethodGet, "/v1/admin-ui/status", "")
	if cert := out["cert"].(map[string]any); cert["source"] != "imported" || cert["health"] != "approaching_expiry" {
		t.Fatalf("cert = %v", cert)
	}
}

func TestSchemeIsHTTPSOnly(t *testing.T) {
	f := newFixture(t, "SWG_MGMT_IP=10.0.2.15\n")
	for _, body := range []string{`{"scheme":"http"}`, `{"hatch_hours":2}`, `{"scheme":"https","hatch_hours":1}`, `{}`} {
		code, out := f.do(t, http.MethodPut, "/v1/admin-ui/scheme", body)
		if code != http.StatusBadRequest || out["detail"] != msgHTTPSOnly {
			t.Fatalf("%s: %d %v", body, code, out)
		}
	}
	code, out := f.do(t, http.MethodPut, "/v1/admin-ui/scheme", `{"scheme":"https","confirm":true}`)
	if code != 200 || out["ok"] != true || out["scheme"] != "https" {
		t.Fatalf("https: %d %v", code, out)
	}
	if code, _ := f.do(t, http.MethodPut, "/v1/admin-ui/scheme", `{"scheme":"https","extra":1}`); code != http.StatusBadRequest {
		t.Fatalf("unknown field: got %d", code)
	}
}

func TestNameChange(t *testing.T) {
	f := newFixture(t, "SWG_MGMT_IP=10.0.2.15\nSWG_ADMIN_FQDN=old.lab\n")
	for _, body := range []string{`{}`, `{"name":"bad name"}`, `{"name":"-x.lab"}`, `{"name":"a..b"}`} {
		if code, _ := f.do(t, http.MethodPut, "/v1/admin-ui/name", body); code != http.StatusBadRequest {
			t.Fatalf("%s: got %d, want 400", body, code)
		}
	}
	code, out := f.do(t, http.MethodPut, "/v1/admin-ui/name", `{"name":"OLD.lab."}`)
	if code != 200 || out["changed"] != false {
		t.Fatalf("unchanged: %d %v", code, out)
	}
	code, out = f.do(t, http.MethodPut, "/v1/admin-ui/name", `{"name":"Admin.Corp.Example"}`)
	if code != http.StatusAccepted || out["admin_name"] != "admin.corp.example" || out["https_url"] != "https://admin.corp.example:8443/" {
		t.Fatalf("accepted: %d %v", code, out)
	}
	<-f.done
	waitIdle(t, f)
	if len(f.names) != 1 || f.names[0] != "admin.corp.example" {
		t.Fatalf("SetAdminName calls = %v", f.names)
	}
	// Clearing passes "" (amastan-priv gets "-").
	code, out = f.do(t, http.MethodPut, "/v1/admin-ui/name", `{"name":""}`)
	if code != http.StatusAccepted || out["https_url"] != "https://10.0.2.15:8443/" {
		t.Fatalf("clear: %d %v", code, out)
	}
	<-f.done
	waitIdle(t, f)
	if f.names[1] != "" {
		t.Fatalf("clear passed %q", f.names[1])
	}
}

func TestNameChangeBusyAndError(t *testing.T) {
	f := newFixture(t, "SWG_MGMT_IP=10.0.2.15\n")
	block := make(chan struct{})
	f.srv.cfg.SetAdminName = func(string) error { <-block; return errors.New("restart failed") }
	if code, _ := f.do(t, http.MethodPut, "/v1/admin-ui/name", `{"name":"swg"}`); code != http.StatusAccepted {
		t.Fatalf("first: %d", code)
	}
	code, out := f.do(t, http.MethodPut, "/v1/admin-ui/name", `{"name":"swg2"}`)
	if code != http.StatusConflict || out["detail"] != msgNameBusy {
		t.Fatalf("second: %d %v", code, out)
	}
	_, st := f.do(t, http.MethodGet, "/v1/admin-ui/status", "")
	if nc := st["name_change"].(map[string]any); nc["running"] != true || nc["target"] != "swg" {
		t.Fatalf("running state = %v", nc)
	}
	close(block)
	waitIdle(t, f)
	_, st = f.do(t, http.MethodGet, "/v1/admin-ui/status", "")
	if nc := st["name_change"].(map[string]any); nc["running"] != false || nc["error"] != "restart failed" || nc["finished_at"] == nil {
		t.Fatalf("finished state = %v", nc)
	}
}

func waitIdle(t *testing.T, f *fixture) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		f.srv.mu.Lock()
		running := f.srv.nameRunning
		f.srv.mu.Unlock()
		if !running {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("name change did not finish")
}

func TestSSHStatusAndClose(t *testing.T) {
	f := newFixture(t, "")
	code, out := f.do(t, http.MethodGet, "/v1/ssh/status", "")
	if code != 200 || out["mode"] != "off" || out["open"] != false || out["password_supported"] != false || out["breakglass_expires_at"] != nil {
		t.Fatalf("closed: %d %v", code, out)
	}
	if out["appliance_id"] != "3f0c6a8e-0000-4000-8000-000000000001" {
		t.Fatalf("appliance_id = %v", out["appliance_id"])
	}
	f.report = &breakglass.StatusReport{
		Active: true, CaseID: "SUP-1", NotAfter: "2026-11-24T18:00:00Z",
		RecentAudit: []string{"a", "b", "c", "d", "e", "f", "g"},
	}
	_, out = f.do(t, http.MethodGet, "/v1/ssh/status", "")
	if out["mode"] != "breakglass" || out["open"] != true || out["case_id"] != "SUP-1" || out["breakglass_expires_at"] != "2026-11-24T18:00:00Z" {
		t.Fatalf("open: %v", out)
	}
	if a := out["recent_audit"].([]any); len(a) != 5 || a[0] != "c" {
		t.Fatalf("recent_audit = %v", a)
	}
	for _, body := range []string{`{"mode":"breakglass","hours":2}`, `{"mode":"readonly"}`} {
		code, out := f.do(t, http.MethodPut, "/v1/ssh/mode", body)
		if code != http.StatusBadRequest || out["detail"] != msgSSHOpenNeedsBundle {
			t.Fatalf("%s: %d %v", body, code, out)
		}
	}
	if f.revoked != 0 {
		t.Fatal("refused modes must not revoke")
	}
	f.report = &breakglass.StatusReport{Summary: "inactive"}
	code, out = f.do(t, http.MethodPut, "/v1/ssh/mode", `{"mode":"off"}`)
	if code != 200 || f.revoked != 1 || out["mode"] != "off" {
		t.Fatalf("off: %d %v revoked=%d", code, out, f.revoked)
	}
	f.srv.cfg.SSHRevoke = func() error { return breakglass.ErrNoActiveBundle }
	if code, _ := f.do(t, http.MethodPut, "/v1/ssh/mode", `{"mode":"off"}`); code != 200 {
		t.Fatalf("off when already closed: %d", code)
	}
	f.srv.cfg.SSHRevoke = func() error { return errors.New("mask failed") }
	if code, _ := f.do(t, http.MethodPut, "/v1/ssh/mode", `{"mode":"off"}`); code != http.StatusServiceUnavailable {
		t.Fatalf("off failure: %d", code)
	}
}

func TestSSHPasswordRefused(t *testing.T) {
	f := newFixture(t, "")
	code, out := f.do(t, http.MethodPost, "/v1/ssh/password", `{"password":"x","confirm_password":"x"}`)
	if code != http.StatusBadRequest || out["detail"] != msgNoSSHPassword {
		t.Fatalf("got %d %v", code, out)
	}
}

func TestMutationRateLimitAndBodyLimit(t *testing.T) {
	f := newFixture(t, "SWG_MGMT_IP=10.0.2.15\n")
	big := `{"name":"` + strings.Repeat("a", maxBodyBytes) + `"}`
	if code, _ := f.do(t, http.MethodPut, "/v1/admin-ui/name", big); code != http.StatusBadRequest {
		t.Fatalf("oversized body: got %d", code)
	}
	for i := 1; i < mutationsPerMinute; i++ {
		if code, _ := f.do(t, http.MethodPut, "/v1/admin-ui/scheme", `{"scheme":"https"}`); code != 200 {
			t.Fatalf("mutation %d: %d", i, code)
		}
	}
	if code, _ := f.do(t, http.MethodPut, "/v1/admin-ui/scheme", `{"scheme":"https"}`); code != http.StatusTooManyRequests {
		t.Fatalf("over limit: got %d", code)
	}
	if code, _ := f.do(t, http.MethodGet, "/v1/admin-ui/status", ""); code != 200 {
		t.Fatalf("reads are not limited: %d", code)
	}
}

func TestEnsureToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "etc", "agent.token")
	tok, err := EnsureToken(path)
	if err != nil || len(tok) != 64 {
		t.Fatalf("token %q err %v", tok, err)
	}
	// 0640 (group SidecarGID as root): sidecar-a must read it; never world (proof33 run 5).
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o640 {
		t.Fatalf("mode %v err %v", fi.Mode(), err)
	}
	again, err := EnsureToken(path)
	if err != nil || again != tok {
		t.Fatalf("second call changed the token")
	}
	_ = os.WriteFile(path, []byte("short\n"), 0o600)
	if renewed, _ := EnsureToken(path); renewed == "short" || len(renewed) != 64 {
		t.Fatalf("short token kept: %q", renewed)
	}
}

func TestListenReplacesStaleSocketOnly(t *testing.T) {
	dir, err := os.MkdirTemp("", "agt") // short path: unix sockets are limited to ~108 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "run", "a.sock")
	ln, err := Listen(sock)
	if err != nil {
		t.Fatal(err)
	}
	// sidecar-a (gid SidecarGID) must connect: 0660 in a 0750 directory, never world (proof33 run 5).
	fi, _ := os.Stat(sock)
	if fi.Mode().Perm() != 0o660 {
		t.Fatalf("socket mode %v, want 0660", fi.Mode().Perm())
	}
	if di, _ := os.Stat(filepath.Dir(sock)); di.Mode().Perm() != 0o750 {
		t.Fatalf("run dir mode %v, want 0750", di.Mode().Perm())
	}
	_ = ln.Close()
	_ = os.WriteFile(sock, []byte("x"), 0o600)
	if _, err := Listen(sock); err == nil {
		t.Fatal("Listen must not delete a regular file")
	}
}

// proof33 run 5: the token was 0600 root, so sidecar-a (uid/gid 10005) could not read it and every
// host-agent feature answered "host agent unreachable". 0640 root:SidecarGID in a 0750 directory.
func TestTokenAndSocketAreSharedWithTheSidecarGroup(t *testing.T) {
	dir, err := os.MkdirTemp("", "agt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	run := filepath.Join(dir, "run")
	tokPath := filepath.Join(run, "token")
	if _, err := EnsureToken(tokPath); err != nil {
		t.Fatal(err)
	}
	ln, err := Listen(filepath.Join(run, "a.sock"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	want := map[string]os.FileMode{run: 0o750, tokPath: 0o640, filepath.Join(run, "a.sock"): 0o660}
	for p, m := range want {
		fi, err := os.Lstat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != m {
			t.Fatalf("%s mode %v, want %v", p, fi.Mode().Perm(), m)
		}
		st := fi.Sys().(*syscall.Stat_t)
		if os.Geteuid() == 0 && (st.Uid != 0 || st.Gid != SidecarGID) {
			t.Fatalf("%s owner %d:%d, want 0:%d", p, st.Uid, st.Gid, SidecarGID)
		}
	}
	// A token kept from an earlier start (0600) is shared again.
	if err := os.Chmod(tokPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureToken(tokPath); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Lstat(tokPath); fi.Mode().Perm() != 0o640 {
		t.Fatalf("kept token mode %v, want 0640", fi.Mode().Perm())
	}
	// A run dir that is a symlink is refused.
	link := filepath.Join(dir, "linked")
	if err := os.Symlink(run, link); err != nil {
		t.Fatal(err)
	}
	if _, err := EnsureToken(filepath.Join(link, "token")); err == nil {
		t.Fatal("a symlinked run dir must be refused")
	}
}
