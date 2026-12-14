package tlsbump

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"sync"
	"testing"
	"time"
)

// Key encodings a CA key file may use.
const (
	rsaPKCS1   = "rsa-pkcs1"
	rsaPKCS8   = "rsa-pkcs8"
	ecSEC1     = "ec-sec1"
	ecPKCS8    = "ec-pkcs8"
	ed25519P8  = "ed25519-pkcs8"
	testCADays = 365
)

var (
	rsaKeyOnce sync.Once
	rsaKey     *rsa.PrivateKey
)

// sharedRSAKey avoids generating an RSA key per test.
func sharedRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	rsaKeyOnce.Do(func() {
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			panic(err)
		}
		rsaKey = k
	})
	return rsaKey
}

type testCA struct {
	certPEM, keyPEM []byte
	ca              *CA
	pool            *x509.CertPool
}

func newTestCA(t *testing.T, kind string, notAfter time.Time) *testCA {
	t.Helper()
	var (
		signer crypto.Signer
		keyDER []byte
		pemTyp string
		err    error
	)
	switch kind {
	case rsaPKCS1, rsaPKCS8:
		k := sharedRSAKey(t)
		signer = k
		if kind == rsaPKCS1 {
			keyDER, pemTyp = x509.MarshalPKCS1PrivateKey(k), "RSA PRIVATE KEY"
		} else {
			keyDER, err = x509.MarshalPKCS8PrivateKey(k)
			pemTyp = "PRIVATE KEY"
		}
	case ecSEC1, ecPKCS8:
		k, gerr := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if gerr != nil {
			t.Fatal(gerr)
		}
		signer = k
		if kind == ecSEC1 {
			keyDER, err = x509.MarshalECPrivateKey(k)
			pemTyp = "EC PRIVATE KEY"
		} else {
			keyDER, err = x509.MarshalPKCS8PrivateKey(k)
			pemTyp = "PRIVATE KEY"
		}
	case ed25519P8:
		_, k, gerr := ed25519.GenerateKey(rand.Reader)
		if gerr != nil {
			t.Fatal(gerr)
		}
		signer = k
		keyDER, err = x509.MarshalPKCS8PrivateKey(k)
		pemTyp = "PRIVATE KEY"
	default:
		t.Fatalf("unknown CA kind %q", kind)
	}
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "Amastan Test CA " + kind, Organization: []string{"AI-SWG"}},
		NotBefore:             time.Now().Add(-2 * time.Hour),
		NotAfter:              notAfter,
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: pemTyp, Bytes: keyDER})
	ca, err := ParseCA(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("ParseCA(%s): %v", kind, err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	return &testCA{certPEM: certPEM, keyPEM: keyPEM, ca: ca, pool: pool}
}
