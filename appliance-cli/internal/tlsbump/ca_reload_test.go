package tlsbump

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func writeCAFiles(t *testing.T, dir, tag string, serial int64) (certPath, keyPath string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: "reload-test-" + tag},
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
	kd, _ := x509.MarshalPKCS8PrivateKey(key)
	certPath = filepath.Join(dir, tag+".crt")
	keyPath = filepath.Join(dir, tag+".key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), 0o400); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath
}

func leafIssuer(leaf *x509.Certificate) string {
	return leaf.Issuer.CommonName
}

func TestCAReloadPicksUpNewCAWithoutRestart(t *testing.T) {
	dir := t.TempDir()
	liveCert := filepath.Join(dir, "ca.crt")
	liveKey := filepath.Join(dir, "ca.key")
	c1, k1 := writeCAFiles(t, dir, "ca1", 1)
	dataCrt, _ := os.ReadFile(c1)
	dataKey, _ := os.ReadFile(k1)
	if err := os.WriteFile(liveCert, dataCrt, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(liveKey, dataKey, 0o400); err != nil {
		t.Fatal(err)
	}

	ca, err := LoadCAFiles(liveCert, liveKey)
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewMinter(ca, 7, 8)
	if err != nil {
		t.Fatal(err)
	}
	tls1, err := m.Certificate("rotate.example")
	if err != nil {
		t.Fatal(err)
	}
	leaf1, _ := x509.ParseCertificate(tls1.Certificate[0])
	if leafIssuer(leaf1) != "reload-test-ca1" {
		t.Fatalf("first mint issuer %q", leafIssuer(leaf1))
	}

	c2, k2 := writeCAFiles(t, dir, "ca2", 2)
	dataCrt, _ = os.ReadFile(c2)
	dataKey, _ = os.ReadFile(k2)
	if err := os.WriteFile(liveCert, dataCrt, 0o644); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(liveKey, 0o600)
	if err := os.WriteFile(liveKey, dataKey, 0o400); err != nil {
		t.Fatal(err)
	}
	ca2, err := LoadCAFiles(liveCert, liveKey)
	if err != nil {
		t.Fatal(err)
	}
	m.ReloadCA(ca2)

	tls2, err := m.Certificate("rotate.example")
	if err != nil {
		t.Fatal(err)
	}
	leaf2, _ := x509.ParseCertificate(tls2.Certificate[0])
	if leafIssuer(leaf2) != "reload-test-ca2" {
		t.Fatalf("after reload issuer %q, want reload-test-ca2", leafIssuer(leaf2))
	}
	if bytes.Equal(tls1.Certificate[0], tls2.Certificate[0]) {
		t.Fatal("reloaded minter still serves the old leaf bytes")
	}
	_ = c2
	_ = k2
}
