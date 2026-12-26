// Package pintest builds throwaway appliance bundles for tests: a self-signed CA and an Ed25519
// box key generated at test time. Nothing here is a real key.
package pintest

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
)

// Bundle is a generated appliance: CA PEM, box key pair, and the pin an agent would record.
type Bundle struct {
	CAPEM     []byte
	BoxKeyPEM []byte
	Key       ed25519.PrivateKey
	Pin       pin.Pin
	// CA issues the appliance's TLS server certificates (the :8443 leaf role).
	CA CA
}

// CA is a throwaway certificate authority that can issue server certificates.
type CA struct {
	PEM  []byte
	Cert *x509.Certificate
	Key  *ecdsa.PrivateKey
}

// New generates a bundle. When dir is not empty it also writes pin.BundleCAFile and
// pin.BundleBoxKeyFile there, as the installer leaves them next to the agent binaries.
func New(t testing.TB, dir string) Bundle {
	t.Helper()
	ca := NewCA(t, "Test Appliance CA")
	caPEM := ca.PEM
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	p, err := pin.FromBundle(caPEM, keyPEM, pin.SourceEnrol)
	if err != nil {
		t.Fatal(err)
	}
	if dir != "" {
		if err := os.WriteFile(filepath.Join(dir, pin.BundleCAFile), caPEM, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, pin.BundleBoxKeyFile), keyPEM, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return Bundle{CAPEM: caPEM, BoxKeyPEM: keyPEM, Key: key, Pin: p, CA: ca}
}

// CAPEM returns a fresh self-signed CA certificate (PEM).
func CAPEM(t testing.TB, cn string) []byte {
	t.Helper()
	return NewCA(t, cn).PEM
}

// NewCA returns a fresh self-signed CA with its key.
func NewCA(t testing.TB, cn string) CA {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return CA{PEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), Cert: cert, Key: priv}
}

// ServerCert issues a TLS server certificate for 127.0.0.1 and localhost (httptest listeners).
func (c CA) ServerCert(t testing.TB) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "test appliance control plane"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1)},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, c.Cert, &priv.PublicKey, c.Key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

// Sign returns the base64 signature the sidecar would attach to msg.
func Sign(key ed25519.PrivateKey, msg []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(key, msg))
}

// SignSoftware returns pkg with the legacy signature, and signature_v2 when Counter > 0.
func SignSoftware(key ed25519.PrivateKey, pkg domain.SoftwareBrowser) domain.SoftwareBrowser {
	pkg.Signature = Sign(key, pin.SoftwareMessage(pkg))
	if pkg.Counter > 0 {
		pkg.SignatureV2 = Sign(key, pin.SoftwareMessageV2(pkg))
	}
	return pkg
}

// SignSoftwareV3 returns pkg with only the OS-bound signature (W7 row 14), over pkg's own OS,
// Format and Arch, as the appliance signs a Linux row.
func SignSoftwareV3(key ed25519.PrivateKey, pkg domain.SoftwareBrowser) domain.SoftwareBrowser {
	pkg.Signature, pkg.SignatureV2 = "", ""
	pkg.SignatureV3 = Sign(key, pin.SoftwareMessageV3(pkg, pin.Platform{OS: pkg.OS, Format: pkg.Format, Arch: pkg.Arch}))
	return pkg
}

// SignTrust returns t with the legacy signature, and signature_v2 when Counter > 0.
func SignTrust(key ed25519.PrivateKey, t domain.TrustPolicy) domain.TrustPolicy {
	t.Signature = Sign(key, pin.TrustMessage(t.CACertPEM, t.InterceptionCAPEM))
	if t.Counter > 0 {
		fresh := pin.Freshness{Counter: t.Counter, IssuedAt: t.IssuedAt}
		t.SignatureV2 = Sign(key, pin.TrustMessageV2(t.CACertPEM, t.InterceptionCAPEM, fresh))
	}
	return t
}

// SignControlPlaneURL returns the base64 legacy signature over url (v1 kind).
func SignControlPlaneURL(key ed25519.PrivateKey, url string) string {
	return Sign(key, pin.ControlPlaneMessage(url))
}

// SignControlPlaneURLV2 returns the base64 v2 signature (counter, issued_at, host, port).
func SignControlPlaneURLV2(key ed25519.PrivateKey, url string, fresh pin.Freshness) string {
	return Sign(key, pin.ControlPlaneMessageV2(url, fresh))
}

// SignTrustNext returns n with the legacy signature, and signature_v2 when Counter > 0.
func SignTrustNext(key ed25519.PrivateKey, n domain.NextCAPolicy) domain.NextCAPolicy {
	n.Signature = Sign(key, pin.TrustNextMessage(n.CACertPEM, n.InterceptionCAPEM))
	if n.Counter > 0 {
		fresh := pin.Freshness{Counter: n.Counter, IssuedAt: n.IssuedAt}
		n.SignatureV2 = Sign(key, pin.TrustNextMessageV2(n.CACertPEM, n.InterceptionCAPEM, fresh))
	}
	return n
}
