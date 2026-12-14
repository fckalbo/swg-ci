package main

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Bundle file names, as pilot-connector/internal/pin/pin.go reads them.
const (
	bundleCAFile     = "ca.crt"
	bundleBoxKeyFile = "box-public-key.pem"
	// bundleThumbFile is ours: the SHA-1 thumbprint of the test CA, for `certutil -delstore`.
	bundleThumbFile = "f002-test-ca-thumbprint.txt"
	// secondCAFile is ours: the certificate of the SECOND CA (the one behind the tls-other-ca
	// listener), for the "CA file replaced" variant of that case. Not part of an agent bundle.
	secondCAFile = "f002-second-ca.crt"
)

// certLifetime bounds every certificate the stub makes. The private keys live in memory only
// and die with the process; the certificates die a day later.
const certLifetime = 24 * time.Hour

// appliance is a throwaway CA plus an Ed25519 "box key", generated at start, never written to
// disk. In S1 it is the attacker's own material (the wrong key). In S2 it is the fake appliance.
type appliance struct {
	caPEM     []byte
	caCert    *x509.Certificate
	caKey     *ecdsa.PrivateKey
	boxKey    ed25519.PrivateKey
	boxPubPEM []byte
	caSHA256  string // lowercase hex SHA-256 of the CA DER (what the agent pins)
	boxSHA256 string // lowercase hex SHA-256 of the box key DER SubjectPublicKeyInfo
	caSHA1    string // uppercase hex SHA-1 thumbprint (Windows certutil form)
}

// newAppliance makes a CA that could do no harm even if a PC trusted it by mistake: valid for a
// day, name-constrained to 127.0.0.1 and one .invalid domain, TLS server use only. The subject
// must not contain "AI-SWG" or "SWG Pilot": the agent counts any root with such a name as the
// appliance CA (pilot-connector/internal/ca/verify_windows.go).
func newAppliance(cn string) (*appliance, error) {
	if strings.Contains(cn, "AI-SWG") || strings.Contains(cn, "SWG Pilot") {
		return nil, fmt.Errorf("test CA name %q would pass for the appliance CA", cn)
	}
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber:                serial(),
		Subject:                     pkix.Name{CommonName: cn, Organization: []string{"F-002 proof window test tool - delete me"}},
		NotBefore:                   now.Add(-5 * time.Minute),
		NotAfter:                    now.Add(certLifetime),
		IsCA:                        true,
		BasicConstraintsValid:       true,
		MaxPathLenZero:              true,
		KeyUsage:                    x509.KeyUsageCertSign,
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{"f002-stub.invalid"},
		PermittedIPRanges:           []*net.IPNet{{IP: net.IPv4(127, 0, 0, 1).To4(), Mask: net.CIDRMask(32, 32)}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	sum1 := sha1.Sum(der)
	return &appliance{
		caPEM:     pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		caCert:    cert,
		caKey:     caKey,
		boxKey:    key,
		boxPubPEM: pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}),
		caSHA256:  hexSHA256(der),
		boxSHA256: hexSHA256(spki),
		caSHA1:    strings.ToUpper(hex.EncodeToString(sum1[:])),
	}, nil
}

// leaf is a TLS server certificate for 127.0.0.1 only, issued by this appliance's CA.
func (a *appliance) leaf() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: "f002 stub listener 127.0.0.1"},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(certLifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1).To4()},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, a.caCert, &key.PublicKey, a.caKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func serial() *big.Int {
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		panic(err)
	}
	return n
}

func hexSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// bundleFingerprints reads an appliance bundle (ca.crt, box-public-key.pem: both public) and
// returns the two fingerprints exactly as the agent computes its pin (internal/pin/pin.go):
// SHA-256 of the certificate DER, SHA-256 of the re-marshalled Ed25519 SubjectPublicKeyInfo.
func bundleFingerprints(dir string) (caSHA256, boxSHA256 string, err error) {
	caRaw, err := os.ReadFile(filepath.Join(dir, bundleCAFile))
	if err != nil {
		return "", "", err
	}
	block, _ := pem.Decode(caRaw)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", "", fmt.Errorf("%s: no PEM certificate", bundleCAFile)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", "", fmt.Errorf("%s: %w", bundleCAFile, err)
	}
	keyRaw, err := os.ReadFile(filepath.Join(dir, bundleBoxKeyFile))
	if err != nil {
		return "", "", err
	}
	kb, _ := pem.Decode(keyRaw)
	if kb == nil || kb.Type != "PUBLIC KEY" {
		return "", "", fmt.Errorf("%s: no PEM public key", bundleBoxKeyFile)
	}
	parsed, err := x509.ParsePKIXPublicKey(kb.Bytes)
	if err != nil {
		return "", "", fmt.Errorf("%s: %w", bundleBoxKeyFile, err)
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return "", "", fmt.Errorf("%s: not an Ed25519 key", bundleBoxKeyFile)
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", "", err
	}
	return hexSHA256(cert.Raw), hexSHA256(spki), nil
}

// writeBundle writes the PUBLIC half of an appliance as an agent bundle folder (and, in s2, the
// certificate of the second CA beside it). The files are
// made read-only: outside Program Files the agent refuses bundle files that are writable
// (pilot-connector/internal/pin/bundle_integrity_windows.go).
func writeBundle(dir string, a, second *appliance) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	files := map[string][]byte{
		bundleCAFile:     a.caPEM,
		bundleBoxKeyFile: a.boxPubPEM,
		bundleThumbFile:  []byte(a.caSHA1 + "\n"),
	}
	if second != nil {
		files[secondCAFile] = second.caPEM
	}
	for name, data := range files {
		path := filepath.Join(dir, name)
		_ = os.Chmod(path, 0o644) // a read-only file from an earlier run
		if err := os.WriteFile(path, data, 0o644); err != nil {
			return err
		}
		if err := os.Chmod(path, 0o444); err != nil {
			return err
		}
	}
	return nil
}

// removeBundle deletes what writeBundle wrote (and the folder when that leaves it empty).
func removeBundle(dir string) {
	for _, name := range []string{bundleCAFile, bundleBoxKeyFile, bundleThumbFile, secondCAFile} {
		path := filepath.Join(dir, name)
		_ = os.Chmod(path, 0o644)
		_ = os.Remove(path)
	}
	_ = os.Remove(dir)
}
