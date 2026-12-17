package tlsbump

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"log"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncBuffer is a log sink the watcher goroutine writes while the test reads it.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// waitForLog waits until the log holds every one of want. The deadline only
// guards against a hang; the wait ends on the log line, not on a timer.
func waitForLog(t *testing.T, logs *syncBuffer, what string, want ...string) {
	t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		got := logs.String()
		all := true
		for _, w := range want {
			if !strings.Contains(got, w) {
				all = false
				break
			}
		}
		if all {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: no log line with %q, got: %q", what, want, got)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func atomicPublishCA(t *testing.T, certPath, keyPath, certPEM, keyPEM string) {
	t.Helper()
	dir := filepath.Dir(certPath)
	stageKey := filepath.Join(dir, ".publish.ca.key")
	stageCrt := filepath.Join(dir, ".publish.ca.crt")
	if err := os.WriteFile(stageKey, []byte(keyPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stageCrt, []byte(certPEM), 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(keyPath, 0o600)
	if err := os.Rename(stageKey, keyPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(stageCrt, certPath); err != nil {
		t.Fatal(err)
	}
}

func makeCAPEM(t *testing.T, cn string, serial int64) (certPEM, keyPEM string, cert *x509.Certificate) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(30 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(key)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})), cert
}

func TestWatchCAFilesReloadsAfterMatchingPairReplace(t *testing.T) {
	dir := t.TempDir()
	liveCert := filepath.Join(dir, "ca.crt")
	liveKey := filepath.Join(dir, "ca.key")

	c1PEM, k1PEM, _ := makeCAPEM(t, "watch-ca-1", 1)
	atomicPublishCA(t, liveCert, liveKey, c1PEM, k1PEM)

	ca1, err := LoadCAFiles(liveCert, liveKey)
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewMinter(ca1, 7, 16)
	if err != nil {
		t.Fatal(err)
	}
	leaf1, err := m.Certificate("picked-up.example")
	if err != nil {
		t.Fatal(err)
	}
	parsed1, _ := x509.ParseCertificate(leaf1.Certificate[0])
	issuer1 := parsed1.Issuer.CommonName

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go WatchCAFilesWithInterval(ctx, liveCert, liveKey, m, log.Default(), 25*time.Millisecond)

	c2PEM, k2PEM, _ := makeCAPEM(t, "watch-ca-2", 2)
	atomicPublishCA(t, liveCert, liveKey, c2PEM, k2PEM)

	deadline := time.Now().Add(2 * time.Second)
	var issuer2 string
	for time.Now().Before(deadline) {
		leaf2, err := m.Certificate("picked-up.example")
		if err != nil {
			time.Sleep(20 * time.Millisecond)
			continue
		}
		parsed2, _ := x509.ParseCertificate(leaf2.Certificate[0])
		issuer2 = parsed2.Issuer.CommonName
		if issuer2 == "watch-ca-2" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if issuer2 != "watch-ca-2" {
		t.Fatalf("issuer after watch still %q (was %q); matching pair not picked up", issuer2, issuer1)
	}
}

func TestWatchCAFilesMismatchedPairKeepsOldCAAndLogsError(t *testing.T) {
	dir := t.TempDir()
	liveCert := filepath.Join(dir, "ca.crt")
	liveKey := filepath.Join(dir, "ca.key")

	c1PEM, k1PEM, _ := makeCAPEM(t, "keep-ca-1", 1)
	atomicPublishCA(t, liveCert, liveKey, c1PEM, k1PEM)

	ca1, err := LoadCAFiles(liveCert, liveKey)
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewMinter(ca1, 7, 16)
	if err != nil {
		t.Fatal(err)
	}
	leaf1, _ := m.Certificate("stays.example")
	parsed1, _ := x509.ParseCertificate(leaf1.Certificate[0])
	issuer1 := parsed1.Issuer.CommonName

	var logBuf syncBuffer
	logger := log.New(&logBuf, "", 0)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go WatchCAFilesWithInterval(ctx, liveCert, liveKey, m, logger, 25*time.Millisecond)
	// The watcher must hold the good pair as its baseline before the bad one lands.
	waitForLog(t, &logBuf, "watcher start", "tls-bump: watching CA", liveCert)

	c2PEM, _, _ := makeCAPEM(t, "wrong-pair-ca", 2)
	atomicPublishCA(t, liveCert, liveKey, c2PEM, k1PEM) // mismatched cert

	waitForLog(t, &logBuf, "expected ERROR log after 3 failed polls", "ERROR", liveCert, "3 polls")
	if strings.Contains(logBuf.String(), "reloaded CA") {
		t.Fatalf("mismatched pair was reloaded: %q", logBuf.String())
	}

	// Re-mint under stale reload should still chain to old CA
	leafFresh, err := m.Certificate("fresh-after-bad.example")
	if err != nil {
		t.Fatal(err)
	}
	parsedFresh, _ := x509.ParseCertificate(leafFresh.Certificate[0])
	if parsedFresh.Issuer.CommonName != issuer1 {
		t.Fatalf("mismatched pair: mint issuer %q want old %q", parsedFresh.Issuer.CommonName, issuer1)
	}

	c2PEMGood, k2PEM, _ := makeCAPEM(t, "good-ca-2", 3)
	atomicPublishCA(t, liveCert, liveKey, c2PEMGood, k2PEM)

	// Keep minting while the reload lands (as TLS handshakes do): a leaf minted
	// under the old CA during the reload must not stay cached afterwards.
	// The deadline only guards against a hang; the loop ends on the reload log line.
	reloaded := `reloaded CA subject="CN=good-ca-2"`
	deadline := time.Now().Add(30 * time.Second)
	for !strings.Contains(logBuf.String(), reloaded) {
		if time.Now().After(deadline) {
			t.Fatalf("matching pair after mismatch was not reloaded, log: %q", logBuf.String())
		}
		if _, err := m.Certificate("good-pair.example"); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	for _, name := range []string{"good-pair.example", "fresh-after-good.example"} {
		leaf3, err := m.Certificate(name)
		if err != nil {
			t.Fatal(err)
		}
		p3, _ := x509.ParseCertificate(leaf3.Certificate[0])
		if p3.Issuer.CommonName != "good-ca-2" {
			t.Fatalf("%s after reload of the matching pair: issuer %q, want good-ca-2", name, p3.Issuer.CommonName)
		}
	}
}
