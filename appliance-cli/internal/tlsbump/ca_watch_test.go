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

	// Keep minting until the ERROR lands: no leaf may ever chain to the wrong-pair CA.
	// The deadline only guards against a hang; the loop ends on the ERROR log line.
	deadline := time.Now().Add(30 * time.Second)
	for {
		got := logBuf.String()
		if strings.Contains(got, "ERROR") && strings.Contains(got, liveCert) && strings.Contains(got, "3 polls") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected ERROR log after 3 failed polls, got: %q", got)
		}
		leaf, err := m.Certificate("during-bad.example")
		if err != nil {
			t.Fatal(err)
		}
		p, _ := x509.ParseCertificate(leaf.Certificate[0])
		if p.Issuer.CommonName != issuer1 {
			t.Fatalf("while the mismatched pair is live: mint issuer %q want old %q", p.Issuer.CommonName, issuer1)
		}
		time.Sleep(5 * time.Millisecond)
	}
	// The wrong-pair CA is never loaded, and nothing is reloaded: a poll between
	// the key and cert renames sees keep-ca-1 again, which the watcher keeps.
	if got := logBuf.String(); strings.Contains(got, "wrong-pair-ca") || strings.Contains(got, "reloaded CA") {
		t.Fatalf("mismatched pair was reloaded: %q", got)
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
	deadline = time.Now().Add(30 * time.Second)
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

// A poll that sees the CA files rewritten with the same pair (the key renamed
// into place before the cert, a re-copy) must keep the CA and its leaf cache.
func TestWatchCAFilesSamePairRewriteKeepsCA(t *testing.T) {
	dir := t.TempDir()
	liveCert := filepath.Join(dir, "ca.crt")
	liveKey := filepath.Join(dir, "ca.key")

	c1PEM, k1PEM, _ := makeCAPEM(t, "same-ca-1", 1)
	atomicPublishCA(t, liveCert, liveKey, c1PEM, k1PEM)
	ca1, err := LoadCAFiles(liveCert, liveKey)
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewMinter(ca1, 7, 16)
	if err != nil {
		t.Fatal(err)
	}
	leaf1, err := m.Certificate("cached.example")
	if err != nil {
		t.Fatal(err)
	}

	var logBuf syncBuffer
	logger := log.New(&logBuf, "", 0)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go WatchCAFilesWithInterval(ctx, liveCert, liveKey, m, logger, 25*time.Millisecond)
	waitForLog(t, &logBuf, "watcher start", "tls-bump: watching CA", liveCert)

	// Half of atomicPublishCA: the key lands (same bytes), the cert does not.
	stageKey := filepath.Join(dir, ".publish.ca.key")
	if err := os.WriteFile(stageKey, []byte(k1PEM), 0o600); err != nil {
		t.Fatal(err)
	}
	// A distinct mtime, whatever the file system timestamp granularity.
	later := time.Now().Add(time.Hour)
	if err := os.Chtimes(stageKey, later, later); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(stageKey, liveKey); err != nil {
		t.Fatal(err)
	}

	// The deadline only guards against a hang; the wait ends on either log line.
	deadline := time.Now().Add(30 * time.Second)
	for {
		got := logBuf.String()
		if strings.Contains(got, "reloaded CA") {
			t.Fatalf("same pair was reloaded (leaf cache and CRL dropped): %q", got)
		}
		if strings.Contains(got, `same CA kept subject="CN=same-ca-1"`) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("watcher did not report the rewritten pair, log: %q", got)
		}
		time.Sleep(5 * time.Millisecond)
	}
	leafAgain, err := m.Certificate("cached.example")
	if err != nil {
		t.Fatal(err)
	}
	if leafAgain != leaf1 {
		t.Fatal("leaf cache dropped on a rewrite of the same CA pair")
	}
}
