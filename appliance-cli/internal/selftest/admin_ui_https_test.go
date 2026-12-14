package selftest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type testLeaf struct {
	certPEM []byte
	keyPEM  []byte
	tlsCert tls.Certificate
	der     []byte
}

func issueTestLeaf(t *testing.T, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, dns string) (*ecdsa.PrivateKey, testLeaf) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: dns},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dns},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	signer := parent
	signerKey := parentKey
	if parent == nil {
		tmpl.IsCA = true
		tmpl.KeyUsage |= x509.KeyUsageCertSign
		tmpl.BasicConstraintsValid = true
		signer = tmpl
		signerKey = key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return key, testLeaf{certPEM: certPEM, keyPEM: keyPEM, tlsCert: tlsCert, der: der}
}

func writeAdminUIFiles(t *testing.T, dir string, leafPEM []byte, source string) (certPath, caPath string) {
	t.Helper()
	certPath = filepath.Join(dir, "admin-ui.crt")
	if err := os.WriteFile(certPath, leafPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if source != "" {
		if err := os.WriteFile(filepath.Join(dir, ".admin-ui-cert-source"), []byte(source+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return certPath, filepath.Join(dir, "ca.crt")
}

func startTLSServer(t *testing.T, leaf testLeaf) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{leaf.tlsCert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func runnerForServer(t *testing.T, srv *httptest.Server, certPath, caPath string) *Runner {
	t.Helper()
	r := NewRunner("test", "127.0.0.1", "127.0.0.1")
	r.AdminUIScheme = "https"
	r.AdminUICert = certPath
	r.AdminUICACert = caPath
	r.HTTP = &http.Client{Timeout: 3 * time.Second}
	testAdminUIBaseURL = srv.URL + "/"
	t.Cleanup(func() { testAdminUIBaseURL = "" })
	return r
}

func mustParseCert(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestST17ImportedMatchingLeafPasses(t *testing.T) {
	dir := t.TempDir()
	caPriv, ca := issueTestLeaf(t, nil, nil, "customer-ca")
	_, leaf := issueTestLeaf(t, mustParseCert(t, ca.der), caPriv, "console")
	certPath, caPath := writeAdminUIFiles(t, dir, leaf.certPEM, "imported")
	// Appliance CA on disk is a different root so chain-to-appliance-CA would fail.
	_, other := issueTestLeaf(t, nil, nil, "appliance-ca")
	if err := os.WriteFile(caPath, other.certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	srv := startTLSServer(t, leaf)
	c := runnerForServer(t, srv, certPath, caPath).AdminUI()
	if c.Status != Pass {
		t.Fatalf("imported matching leaf: got %s (%s) fix=%s", c.Status, c.Detail, c.Fix)
	}
}

func TestST17ImportedMismatchedLeafFails(t *testing.T) {
	dir := t.TempDir()
	caPriv, ca := issueTestLeaf(t, nil, nil, "customer-ca")
	_, onDisk := issueTestLeaf(t, mustParseCert(t, ca.der), caPriv, "console")
	_, served := issueTestLeaf(t, mustParseCert(t, ca.der), caPriv, "console-other")
	certPath, caPath := writeAdminUIFiles(t, dir, onDisk.certPEM, "imported")
	if err := os.WriteFile(caPath, ca.certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	srv := startTLSServer(t, served)
	c := runnerForServer(t, srv, certPath, caPath).AdminUI()
	if c.Status != Fail {
		t.Fatalf("want Fail, got %s: %s", c.Status, c.Detail)
	}
	if strings.Contains(c.Detail, "no answer") {
		t.Fatalf("TLS mismatch must not look like no answer: %s", c.Detail)
	}
	if !strings.Contains(strings.ToLower(c.Detail), "certificate") {
		t.Fatalf("detail should name the certificate problem: %s", c.Detail)
	}
	if c.Fix != "amastan cert show" {
		t.Fatalf("fix=%q", c.Fix)
	}
}

func TestST17CAIssuedUnderApplianceCAPasses(t *testing.T) {
	dir := t.TempDir()
	caPriv, ca := issueTestLeaf(t, nil, nil, "appliance-ca")
	_, leaf := issueTestLeaf(t, mustParseCert(t, ca.der), caPriv, "console")
	certPath, caPath := writeAdminUIFiles(t, dir, leaf.certPEM, "ca-issued")
	if err := os.WriteFile(caPath, ca.certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	srv := startTLSServer(t, leaf)
	c := runnerForServer(t, srv, certPath, caPath).AdminUI()
	if c.Status != Pass {
		t.Fatalf("ca-issued under appliance CA: got %s (%s)", c.Status, c.Detail)
	}
}

func TestST17CAIssuedSignedByOtherCAFailsWithNewMessage(t *testing.T) {
	dir := t.TempDir()
	_, applianceCA := issueTestLeaf(t, nil, nil, "appliance-ca")
	otherPriv, otherCA := issueTestLeaf(t, nil, nil, "other-ca")
	_, leaf := issueTestLeaf(t, mustParseCert(t, otherCA.der), otherPriv, "console")
	certPath, caPath := writeAdminUIFiles(t, dir, leaf.certPEM, "ca-issued")
	if err := os.WriteFile(caPath, applianceCA.certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	srv := startTLSServer(t, leaf)
	c := runnerForServer(t, srv, certPath, caPath).AdminUI()
	if c.Status != Fail {
		t.Fatalf("want Fail, got %s: %s", c.Status, c.Detail)
	}
	if strings.Contains(c.Detail, "no answer") {
		t.Fatalf("wrong CA must not look like no answer: %s", c.Detail)
	}
	if !strings.Contains(strings.ToLower(c.Detail), "certificate") {
		t.Fatalf("detail should name the certificate: %s", c.Detail)
	}
	if c.Fix != "amastan cert show" {
		t.Fatalf("fix=%q", c.Fix)
	}
}

func TestST17UnknownMarkerFails(t *testing.T) {
	dir := t.TempDir()
	caPriv, ca := issueTestLeaf(t, nil, nil, "appliance-ca")
	_, leaf := issueTestLeaf(t, mustParseCert(t, ca.der), caPriv, "console")
	certPath, caPath := writeAdminUIFiles(t, dir, leaf.certPEM, "mystery-source")
	if err := os.WriteFile(caPath, ca.certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	srv := startTLSServer(t, leaf)
	c := runnerForServer(t, srv, certPath, caPath).AdminUI()
	if c.Status != Fail {
		t.Fatalf("unknown marker want Fail, got %s: %s", c.Status, c.Detail)
	}
	if !strings.Contains(strings.ToLower(c.Detail), "source") && !strings.Contains(strings.ToLower(c.Detail), "marker") {
		t.Fatalf("detail should name the marker/source: %s", c.Detail)
	}
}

func TestST17EmptyMarkerFails(t *testing.T) {
	dir := t.TempDir()
	caPriv, ca := issueTestLeaf(t, nil, nil, "appliance-ca")
	_, leaf := issueTestLeaf(t, mustParseCert(t, ca.der), caPriv, "console")
	certPath, caPath := writeAdminUIFiles(t, dir, leaf.certPEM, "")
	if err := os.WriteFile(filepath.Join(dir, ".admin-ui-cert-source"), []byte("   \n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caPath, ca.certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	srv := startTLSServer(t, leaf)
	c := runnerForServer(t, srv, certPath, caPath).AdminUI()
	if c.Status != Fail {
		t.Fatalf("empty marker want Fail, got %s: %s", c.Status, c.Detail)
	}
	if !strings.Contains(strings.ToLower(c.Detail), "empty") {
		t.Fatalf("detail should say empty marker: %s", c.Detail)
	}
}

func TestST17UnreadableMarkerFails(t *testing.T) {
	if os.Geteuid() == 0 {
		// mode 000 is still readable as root; this path needs a non-root run
		t.Skip("skipping unreadable-marker check when running as root (mode 000 still readable)")
	}
	dir := t.TempDir()
	caPriv, ca := issueTestLeaf(t, nil, nil, "appliance-ca")
	_, leaf := issueTestLeaf(t, mustParseCert(t, ca.der), caPriv, "console")
	certPath, caPath := writeAdminUIFiles(t, dir, leaf.certPEM, "imported")
	if err := os.WriteFile(caPath, ca.certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, ".admin-ui-cert-source")
	if err := os.Chmod(marker, 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(marker, 0o644) })
	srv := startTLSServer(t, leaf)
	c := runnerForServer(t, srv, certPath, caPath).AdminUI()
	if c.Status != Fail {
		t.Fatalf("unreadable marker want Fail, got %s: %s", c.Status, c.Detail)
	}
	if !strings.Contains(strings.ToLower(c.Detail), "unreadable") {
		t.Fatalf("detail should say unreadable: %s", c.Detail)
	}
}

func TestST17ImportedEmptyCertFails(t *testing.T) {
	dir := t.TempDir()
	certPath, caPath := writeAdminUIFiles(t, dir, []byte{}, "imported")
	_, ca := issueTestLeaf(t, nil, nil, "appliance-ca")
	if err := os.WriteFile(caPath, ca.certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	r := NewRunner("test", "127.0.0.1", "127.0.0.1")
	r.AdminUIScheme = "https"
	r.AdminUICert = certPath
	r.AdminUICACert = caPath
	r.HTTP = &http.Client{Timeout: time.Second}
	testAdminUIBaseURL = "https://127.0.0.1:1/"
	t.Cleanup(func() { testAdminUIBaseURL = "" })
	c := r.AdminUI()
	if c.Status != Fail {
		t.Fatalf("empty imported cert want Fail, got %s: %s", c.Status, c.Detail)
	}
	if !strings.Contains(strings.ToLower(c.Detail), "certificate") {
		t.Fatalf("detail should name the certificate: %s", c.Detail)
	}
	if c.Fix != "amastan cert show" {
		t.Fatalf("fix=%q", c.Fix)
	}
}

func TestST17ImportedFirstPEMBlockNotServedLeafFails(t *testing.T) {
	dir := t.TempDir()
	caPriv, ca := issueTestLeaf(t, nil, nil, "customer-ca")
	_, intermediate := issueTestLeaf(t, mustParseCert(t, ca.der), caPriv, "intermediate")
	_, leaf := issueTestLeaf(t, mustParseCert(t, ca.der), caPriv, "console")
	// First PEM block is not the served leaf (intermediate before leaf).
	onDisk := append(append([]byte{}, intermediate.certPEM...), leaf.certPEM...)
	certPath, caPath := writeAdminUIFiles(t, dir, onDisk, "imported")
	if err := os.WriteFile(caPath, ca.certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	srv := startTLSServer(t, leaf)
	c := runnerForServer(t, srv, certPath, caPath).AdminUI()
	if c.Status != Fail {
		t.Fatalf("want Fail when first PEM block is not served leaf, got %s: %s", c.Status, c.Detail)
	}
	if strings.Contains(c.Detail, "no answer") {
		t.Fatalf("wrong first PEM block must not look like no answer: %s", c.Detail)
	}
	if !strings.Contains(strings.ToLower(c.Detail), "certificate") {
		t.Fatalf("detail should name the certificate: %s", c.Detail)
	}
	if c.Fix != "amastan cert show" {
		t.Fatalf("fix=%q", c.Fix)
	}
}

func TestST17NoMarkerBehavesAsCAIssued(t *testing.T) {
	dir := t.TempDir()
	caPriv, ca := issueTestLeaf(t, nil, nil, "appliance-ca")
	_, leaf := issueTestLeaf(t, mustParseCert(t, ca.der), caPriv, "console")
	certPath, caPath := writeAdminUIFiles(t, dir, leaf.certPEM, "")
	if err := os.WriteFile(caPath, ca.certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".admin-ui-cert-source")); !os.IsNotExist(err) {
		t.Fatalf("expected no marker file, stat err=%v", err)
	}
	srv := startTLSServer(t, leaf)
	c := runnerForServer(t, srv, certPath, caPath).AdminUI()
	if c.Status != Pass {
		t.Fatalf("no marker should behave as ca-issued Pass, got %s (%s)", c.Status, c.Detail)
	}
}

func caIssuedRunnerOnURL(t *testing.T, probeURL string) *Runner {
	t.Helper()
	dir := t.TempDir()
	caPriv, ca := issueTestLeaf(t, nil, nil, "appliance-ca")
	_, leaf := issueTestLeaf(t, mustParseCert(t, ca.der), caPriv, "console")
	certPath, caPath := writeAdminUIFiles(t, dir, leaf.certPEM, "ca-issued")
	if err := os.WriteFile(caPath, ca.certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	r := NewRunner("test", "127.0.0.1", "127.0.0.1")
	r.AdminUIScheme = "https"
	r.AdminUICert = certPath
	r.AdminUICACert = caPath
	r.HTTP = &http.Client{Timeout: time.Second}
	testAdminUIBaseURL = probeURL
	t.Cleanup(func() { testAdminUIBaseURL = "" })
	return r
}

func TestST17PlainHTTPListenerIsNoAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	httpsURL := "https://" + strings.TrimPrefix(srv.URL, "http://") + "/"
	c := caIssuedRunnerOnURL(t, httpsURL).AdminUI()
	if c.Status != Fail {
		t.Fatalf("want Fail, got %s: %s", c.Status, c.Detail)
	}
	if !strings.Contains(c.Detail, "no answer") {
		t.Fatalf("plain HTTP listener must say no answer, not cert: %s", c.Detail)
	}
	if c.Fix != "amastan restart admin-ui" {
		t.Fatalf("fix=%q", c.Fix)
	}
	if strings.Contains(strings.ToLower(c.Detail), "certificate") {
		t.Fatalf("plain HTTP must not be classified as certificate: %s", c.Detail)
	}
}

func TestST17AcceptAndCloseIsNoAnswer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, acceptErr := ln.Accept()
			if acceptErr != nil {
				return
			}
			_ = conn.Close()
		}
	}()
	c := caIssuedRunnerOnURL(t, "https://"+ln.Addr().String()+"/").AdminUI()
	if c.Status != Fail {
		t.Fatalf("want Fail, got %s: %s", c.Status, c.Detail)
	}
	if !strings.Contains(c.Detail, "no answer") {
		t.Fatalf("accept-and-close must say no answer, not cert: %s", c.Detail)
	}
	if c.Fix != "amastan restart admin-ui" {
		t.Fatalf("fix=%q", c.Fix)
	}
	if strings.Contains(strings.ToLower(c.Detail), "certificate") {
		t.Fatalf("accept-and-close must not be classified as certificate: %s", c.Detail)
	}
}

func TestIsAdminUICertVerifyFailureRejectsNonCertTLS(t *testing.T) {
	// P3: handshake / record errors mention "tls:" but are not certificate verify failures.
	nonCert := []error{
		errors.New("tls: first record does not look like a TLS handshake"),
		errors.New("tls: received record with version 301 when expecting version 303"),
		errors.New("remote error: tls: unexpected message"),
		errors.New("http: server gave HTTP response to HTTPS client"),
		errors.New("EOF"),
	}
	for _, err := range nonCert {
		if isAdminUICertVerifyFailure(err) {
			t.Fatalf("non-cert TLS failure wrongly classified as certificate: %v", err)
		}
	}
	if !isAdminUICertVerifyFailure(errAdminUICertUnexpected) {
		t.Fatal("imported pin failure must stay a certificate classify")
	}
	if !isAdminUICertVerifyFailure(x509.UnknownAuthorityError{}) {
		t.Fatal("UnknownAuthorityError must stay a certificate classify")
	}
}

func TestST17ServerDownIsNoAnswer(t *testing.T) {
	dir := t.TempDir()
	caPriv, ca := issueTestLeaf(t, nil, nil, "appliance-ca")
	_, leaf := issueTestLeaf(t, mustParseCert(t, ca.der), caPriv, "console")
	certPath, caPath := writeAdminUIFiles(t, dir, leaf.certPEM, "ca-issued")
	if err := os.WriteFile(caPath, ca.certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	r := NewRunner("test", "127.0.0.1", "127.0.0.1")
	r.AdminUIScheme = "https"
	r.AdminUICert = certPath
	r.AdminUICACert = caPath
	r.HTTP = &http.Client{Timeout: time.Second}
	testAdminUIBaseURL = "https://" + addr + "/"
	t.Cleanup(func() { testAdminUIBaseURL = "" })
	c := r.AdminUI()
	if c.Status != Fail {
		t.Fatalf("want Fail, got %s: %s", c.Status, c.Detail)
	}
	if !strings.Contains(c.Detail, "no answer") {
		t.Fatalf("down server must say no answer: %s", c.Detail)
	}
	if c.Fix != "amastan restart admin-ui" {
		t.Fatalf("fix=%q", c.Fix)
	}
}
