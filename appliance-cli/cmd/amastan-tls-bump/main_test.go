package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// TestMain lets tests run the real main() in a subprocess to check exit codes.
func TestMain(m *testing.M) {
	if args := os.Getenv("TLSBUMP_RUN_MAIN"); args != "" {
		os.Args = append([]string{"amastan-tls-bump"}, strings.Fields(args)...)
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func writeCA(t *testing.T, dir string) (certPath, keyPath string, pool *x509.CertPool) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "cmd test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(30 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	certPath, keyPath = filepath.Join(dir, "ca.crt"), filepath.Join(dir, "ca.key")
	os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), 0o400)
	c, _ := x509.ParseCertificate(der)
	pool = x509.NewCertPool()
	pool.AddCert(c)
	return certPath, keyPath, pool
}

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func envFunc(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestRunRefusesWithoutCA(t *testing.T) {
	dir := t.TempDir()
	env := map[string]string{
		"BUMP_CA_CERT":       filepath.Join(dir, "missing.crt"),
		"BUMP_CA_KEY":        filepath.Join(dir, "missing.key"),
		"BUMP_LISTEN":        "127.0.0.1:0",
		"BUMP_HEALTH_LISTEN": "127.0.0.1:0",
	}
	err := run(context.Background(), envFunc(env), io.Discard, nil)
	if err == nil || !strings.Contains(err.Error(), "refusing to start") || !strings.Contains(err.Error(), "missing.crt") {
		t.Fatalf("want refusal naming the CA path, got %v", err)
	}
	// Exit code of the real binary entry point.
	// TLSBUMP_RUN_MAIN must be non-empty; a lone space yields no extra args.
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "TLSBUMP_RUN_MAIN= ", "BUMP_CA_CERT="+env["BUMP_CA_CERT"], "BUMP_CA_KEY="+env["BUMP_CA_KEY"],
		"BUMP_LISTEN=127.0.0.1:0", "BUMP_HEALTH_LISTEN=127.0.0.1:0")
	var ee *exec.ExitError
	if err := cmd.Run(); !errors.As(err, &ee) || ee.ExitCode() != 1 {
		t.Fatalf("main without CA: want exit 1, got %v", err)
	}
}

func TestRunServesAndHealthcheck(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath, pool := writeCA(t, dir)
	upstream := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "via-upstream "+r.Header.Get("X-Amastan-Client-IP"))
	})}
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go upstream.Serve(upLn)
	defer upstream.Close()

	env := map[string]string{
		"BUMP_CA_CERT":       certPath,
		"BUMP_CA_KEY":        keyPath,
		"BUMP_LISTEN":        "127.0.0.1:0",
		"BUMP_HEALTH_LISTEN": "127.0.0.1:0",
		"BUMP_UPSTREAM":      "http://" + upLn.Addr().String(),
	}
	// Proxy env vars must be ignored by the upstream transport.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:1")
	t.Setenv("NO_PROXY", "")
	ctx, cancel := context.WithCancel(context.Background())
	addrs := make(chan [2]net.Addr, 1)
	logs := &lockedBuf{}
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, envFunc(env), logs, func(b, h net.Addr) { addrs <- [2]net.Addr{b, h} })
	}()
	var a [2]net.Addr
	select {
	case a = <-addrs:
	case err := <-done:
		t.Fatalf("run exited early: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("run did not become ready")
	}

	// -healthcheck against the live health listener.
	_, healthPort, _ := net.SplitHostPort(a[1].String())
	hcEnv := map[string]string{"BUMP_HEALTH_LISTEN": ":" + healthPort}
	if err := healthcheck(envFunc(hcEnv)); err != nil {
		t.Fatalf("healthcheck: %v", err)
	}
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "TLSBUMP_RUN_MAIN=-healthcheck", "BUMP_HEALTH_LISTEN=:"+healthPort)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("-healthcheck exit: %v %s", err, out)
	}

	// One request through the bump listener.
	c, err := net.Dial("tcp", a[0].String())
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(c, "PROXY TCP6 2001:db8::7 2001:db8::1 40000 443\r\n")
	tc := tls.Client(c, &tls.Config{RootCAs: pool, ServerName: "example.com"})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	if cdp := tc.ConnectionState().PeerCertificates[0].CRLDistributionPoints; len(cdp) != 0 {
		t.Fatalf("no BUMP_CRL_HOST must mean no CDP, got %q", cdp)
	}
	io.WriteString(tc, "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n")
	body, _ := io.ReadAll(tc)
	tc.Close()
	if !bytes.Contains(body, []byte("via-upstream 2001:db8::7")) {
		t.Fatalf("response: %q", body)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run returned %v", err)
		}
	case <-time.After(25 * time.Second):
		t.Fatal("graceful shutdown hung")
	}
	if l := logs.String(); strings.Contains(l, "PRIVATE KEY") || !strings.Contains(l, "shutting down") {
		t.Fatalf("unexpected logs: %s", l)
	}

	// Health listener is gone: -healthcheck must now fail with exit 1.
	if err := healthcheck(envFunc(hcEnv)); err == nil {
		t.Fatal("healthcheck succeeded after shutdown")
	}
	cmd = exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "TLSBUMP_RUN_MAIN=-healthcheck", "BUMP_HEALTH_LISTEN=:"+healthPort)
	var ee *exec.ExitError
	if err := cmd.Run(); !errors.As(err, &ee) || ee.ExitCode() != 1 {
		t.Fatalf("-healthcheck with nothing listening: want exit 1, got %v", err)
	}
}

func TestHealthcheckNon200(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	})}
	go srv.Serve(ln)
	defer srv.Close()
	err = healthcheck(envFunc(map[string]string{"BUMP_HEALTH_LISTEN": ln.Addr().String()}))
	if err == nil || !strings.Contains(err.Error(), "503") {
		t.Fatalf("want 503 failure, got %v", err)
	}
}

func TestHealthcheckArgs(t *testing.T) {
	for _, a := range []string{"-healthcheck", "--healthcheck", "healthcheck"} {
		if !isHealthcheckArg(a) {
			t.Fatalf("%q not accepted", a)
		}
	}
	if isHealthcheckArg("-h") {
		t.Fatal("-h accepted as healthcheck")
	}
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "TLSBUMP_RUN_MAIN=-bogus")
	var ee *exec.ExitError
	if err := cmd.Run(); !errors.As(err, &ee) || ee.ExitCode() != 2 {
		t.Fatalf("unknown flag: want exit 2, got %v", err)
	}
}

// Test 11. With BUMP_CRL_HOST set, the running health listener serves the
// CRL that the leaves on the bump listener name.
func TestRunServesCRL(t *testing.T) {
	dir := t.TempDir()
	certPath, keyPath, pool := writeCA(t, dir)
	pemBytes, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(pemBytes)
	caCert, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	crlPath := "/amastan/pki/" + hex.EncodeToString(caCert.SubjectKeyId) + ".crl"

	env := map[string]string{
		"BUMP_CA_CERT":       certPath,
		"BUMP_CA_KEY":        keyPath,
		"BUMP_LISTEN":        "127.0.0.1:0",
		"BUMP_HEALTH_LISTEN": "127.0.0.1:0",
		"BUMP_UPSTREAM":      "http://127.0.0.1:1",
		"BUMP_CRL":           "on",
		"BUMP_CRL_HOST":      "192.0.2.10",
	}
	ctx, cancel := context.WithCancel(context.Background())
	addrs := make(chan [2]net.Addr, 1)
	done := make(chan error, 1)
	go func() {
		done <- run(ctx, envFunc(env), io.Discard, func(b, h net.Addr) { addrs <- [2]net.Addr{b, h} })
	}()
	var a [2]net.Addr
	select {
	case a = <-addrs:
	case err := <-done:
		t.Fatalf("run exited early: %v", err)
	case <-time.After(10 * time.Second):
		t.Fatal("run did not become ready")
	}

	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}
	resp, err := client.Get("http://" + a[1].String() + crlPath)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/pkix-crl" {
		t.Fatalf("GET %s: %d %q", crlPath, resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	crl, err := x509.ParseRevocationList(body)
	if err != nil {
		t.Fatal(err)
	}
	if err := crl.CheckSignatureFrom(caCert); err != nil {
		t.Fatalf("CRL signature: %v", err)
	}
	if len(crl.RevokedCertificateEntries) != 0 || !bytes.Equal(crl.AuthorityKeyId, caCert.SubjectKeyId) {
		t.Fatal("CRL must be empty and name the CA key id")
	}
	if resp, err = client.Get("http://" + a[1].String() + "/healthz"); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz with CRL on: %v", err)
	}
	resp.Body.Close()

	c, err := net.Dial("tcp", a[0].String())
	if err != nil {
		t.Fatal(err)
	}
	io.WriteString(c, "PROXY TCP4 198.51.100.7 192.0.2.10 40000 443\r\n")
	tc := tls.Client(c, &tls.Config{RootCAs: pool, ServerName: "example.com"})
	if err := tc.Handshake(); err != nil {
		t.Fatal(err)
	}
	cdp := tc.ConnectionState().PeerCertificates[0].CRLDistributionPoints
	tc.Close()
	if want := "http://192.0.2.10" + crlPath; len(cdp) != 1 || cdp[0] != want {
		t.Fatalf("leaf CDP %q, want [%q]", cdp, want)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run returned %v", err)
		}
	case <-time.After(25 * time.Second):
		t.Fatal("graceful shutdown hung")
	}

	// A CRL host that is not a usable data address refuses start.
	// Bounded, so a regression that accepts the host fails instead of serving forever.
	for _, bad := range []string{"127.0.0.1", "0.0.0.0", "2001:db8::1", "data.example"} {
		env["BUMP_CRL_HOST"] = bad
		rctx, rcancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := run(rctx, envFunc(env), io.Discard, nil)
		rcancel()
		if err == nil || !strings.Contains(err.Error(), "BUMP_CRL_HOST") {
			t.Fatalf("BUMP_CRL_HOST=%q: want refusal, got %v", bad, err)
		}
	}
}
