package ca

import (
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

func writeTestCA(t *testing.T, dir, cn string) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, cn+".crt")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: der}); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()
	return path
}

// W4-CA round 7 P2: NSS nickname must come from the certificate CN so Pilot /
// Appliance / Interception can coexist as three distinct nicknames in NSS.
func TestNSSNicknameForCA_ThreeDistinctCNs(t *testing.T) {
	dir := t.TempDir()
	pilot := writeTestCA(t, dir, LegacyPilotCACN)
	appliance := writeTestCA(t, dir, ApplianceCACN)
	interception := writeTestCA(t, dir, InterceptionCACN)

	nPilot := NSSNicknameForCA(pilot)
	nAppliance := NSSNicknameForCA(appliance)
	nInterception := NSSNicknameForCA(interception)

	if nPilot != LegacyPilotCACN {
		t.Fatalf("Pilot nickname: got %q want %q", nPilot, LegacyPilotCACN)
	}
	if nAppliance != ApplianceCACN {
		t.Fatalf("Appliance nickname: got %q want %q", nAppliance, ApplianceCACN)
	}
	if nInterception != InterceptionCACN {
		t.Fatalf("Interception nickname: got %q want %q", nInterception, InterceptionCACN)
	}
	if nPilot == nAppliance || nPilot == nInterception || nAppliance == nInterception {
		t.Fatalf("nicknames must be distinct: %q %q %q", nPilot, nAppliance, nInterception)
	}
}

// install_linux uses NSSNicknameForCA(caPath): two roots → two nicknames so both
// can sit in the same NSS DB (Firefox/Chromium).
func TestInstallLinuxTwoRootsTwoNicknames(t *testing.T) {
	dir := t.TempDir()
	appliance := writeTestCA(t, dir, ApplianceCACN)
	interception := writeTestCA(t, dir, InterceptionCACN)

	a := NSSNicknameForCA(appliance)
	b := NSSNicknameForCA(interception)
	if a == b {
		t.Fatalf("install_linux would collide NSS nicknames for two roots: both %q", a)
	}
	if a != ApplianceCACN || b != InterceptionCACN {
		t.Fatalf("got nicknames %q / %q; want %q / %q", a, b, ApplianceCACN, InterceptionCACN)
	}
}
