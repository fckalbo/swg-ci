package tlsbump

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestParseCAKeyEncodings(t *testing.T) {
	far := time.Now().Add(testCADays * 24 * time.Hour)
	for _, kind := range []string{rsaPKCS1, rsaPKCS8, ecSEC1, ecPKCS8, ed25519P8} {
		tc := newTestCA(t, kind, far)
		if !bytes.Equal(tc.ca.KeyID, tc.ca.Cert.SubjectKeyId) {
			t.Fatalf("%s: KeyID should be the CA SubjectKeyId", kind)
		}
		// RFC 5280 method 1 must match what Go puts in SubjectKeyId, which is
		// what a CA without SKI (certmgmt/crypto.py) relies on.
		id, err := publicKeyID(tc.ca.Cert)
		if err != nil || !bytes.Equal(id, tc.ca.Cert.SubjectKeyId) {
			t.Fatalf("%s: publicKeyID=%x err=%v want %x", kind, id, err, tc.ca.Cert.SubjectKeyId)
		}
	}
}

func TestParseCARejects(t *testing.T) {
	far := time.Now().Add(testCADays * 24 * time.Hour)
	a := newTestCA(t, ecSEC1, far)
	b := newTestCA(t, ecPKCS8, far)
	if _, err := ParseCA(a.certPEM, b.keyPEM); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("mismatched key: %v", err)
	}
	if _, err := ParseCA(nil, a.keyPEM); err == nil {
		t.Fatal("empty cert accepted")
	}
	if _, err := ParseCA(a.certPEM, []byte("not pem")); err == nil {
		t.Fatal("garbage key accepted")
	}
	// A leaf (CA:FALSE) must not be usable as the CA.
	m, err := NewMinter(a.ca, 7, 0)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := m.Certificate("example.com")
	if err != nil {
		t.Fatal(err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Certificate[0]})
	der, _ := x509.MarshalECPrivateKey(m.leafKey)
	leafKey := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	if _, err := ParseCA(leafPEM, leafKey); err == nil || !strings.Contains(err.Error(), "not a CA") {
		t.Fatalf("leaf as CA: %v", err)
	}
	if _, err := LoadCAFiles("/nonexistent/ca.crt", "/nonexistent/ca.key"); err == nil {
		t.Fatal("missing files accepted")
	}
}

func TestParseCAWithoutSubjectKeyID(t *testing.T) {
	// certmgmt/crypto.py's CA has no SKI extension, so the leaf AKID is then
	// computed from the CA public key. Go always adds an SKI to CA templates,
	// so check the fallback on a copy with the SKI removed.
	far := time.Now().Add(testCADays * 24 * time.Hour)
	tc := newTestCA(t, rsaPKCS8, far)
	cert := *tc.ca.Cert
	cert.SubjectKeyId = nil
	id, err := publicKeyID(&cert)
	if err != nil || !bytes.Equal(id, tc.ca.Cert.SubjectKeyId) {
		t.Fatalf("fallback key id %x, want %x (err %v)", id, tc.ca.Cert.SubjectKeyId, err)
	}
}

func checkLeaf(t *testing.T, tc *testCA, m *Minter, sni, want string, now time.Time) *x509.Certificate {
	t.Helper()
	c, err := m.Certificate(sni)
	if err != nil {
		t.Fatalf("mint %q: %v", sni, err)
	}
	if len(c.Certificate) != 2 || !bytes.Equal(c.Certificate[1], tc.ca.Cert.Raw) {
		t.Fatalf("chain must be leaf+CA, got %d certs", len(c.Certificate))
	}
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		DNSName:     want,
		Roots:       tc.pool,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		t.Fatalf("leaf does not verify for %q: %v", want, err)
	}
	if leaf.Subject.CommonName != want || len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != want {
		t.Fatalf("CN=%q SAN=%v, want %q", leaf.Subject.CommonName, leaf.DNSNames, want)
	}
	if len(leaf.IPAddresses)+len(leaf.EmailAddresses)+len(leaf.URIs) != 0 {
		t.Fatal("unexpected non-DNS SANs")
	}
	if leaf.KeyUsage != x509.KeyUsageDigitalSignature {
		t.Fatalf("KeyUsage=%v", leaf.KeyUsage)
	}
	if len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Fatalf("ExtKeyUsage=%v", leaf.ExtKeyUsage)
	}
	if leaf.IsCA {
		t.Fatal("leaf is a CA")
	}
	if !bytes.Equal(leaf.AuthorityKeyId, tc.ca.KeyID) {
		t.Fatalf("AKID %x, want %x", leaf.AuthorityKeyId, tc.ca.KeyID)
	}
	pk, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || pk.Curve != elliptic.P256() {
		t.Fatalf("leaf key must be ECDSA P-256, got %T", leaf.PublicKey)
	}
	if leaf.SerialNumber.Sign() <= 0 || leaf.SerialNumber.BitLen() > 128 {
		t.Fatalf("serial %s not a positive 128-bit value", leaf.SerialNumber)
	}
	if d := now.Add(-time.Hour).Sub(leaf.NotBefore); d < -time.Second || d > time.Second {
		t.Fatalf("NotBefore %s, want now-1h", leaf.NotBefore)
	}
	return leaf
}

func TestMintRSAAndECDSA(t *testing.T) {
	far := time.Now().Add(testCADays * 24 * time.Hour)
	for _, kind := range []string{rsaPKCS8, rsaPKCS1, ecSEC1, ed25519P8} {
		t.Run(kind, func(t *testing.T) {
			tc := newTestCA(t, kind, far)
			m, err := NewMinter(tc.ca, 7, 0)
			if err != nil {
				t.Fatal(err)
			}
			now := time.Now()
			m.now = func() time.Time { return now }
			leaf := checkLeaf(t, tc, m, "Example.COM", "example.com", now)
			if d := now.Add(7 * 24 * time.Hour).Sub(leaf.NotAfter); d < -time.Second || d > time.Second {
				t.Fatalf("NotAfter %s, want now+7d", leaf.NotAfter)
			}
		})
	}
}

func TestMintNotAfterCappedByCA(t *testing.T) {
	caEnd := time.Now().Add(3 * 24 * time.Hour).Truncate(time.Second)
	tc := newTestCA(t, ecPKCS8, caEnd)
	m, err := NewMinter(tc.ca, 7, 0)
	if err != nil {
		t.Fatal(err)
	}
	leaf := checkLeaf(t, tc, m, "capped.example", "capped.example", time.Now())
	if !leaf.NotAfter.Equal(tc.ca.Cert.NotAfter) {
		t.Fatalf("NotAfter %s, want CA NotAfter %s", leaf.NotAfter, tc.ca.Cert.NotAfter)
	}
	m.now = func() time.Time { return caEnd.Add(time.Minute) }
	if _, err := m.Certificate("late.example"); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("mint after CA expiry: %v", err)
	}
}

func TestMintCacheReuseAndRemint(t *testing.T) {
	tc := newTestCA(t, rsaPKCS8, time.Now().Add(testCADays*24*time.Hour))
	m, err := NewMinter(tc.ca, 7, 0)
	if err != nil {
		t.Fatal(err)
	}
	base := time.Now()
	clock := base
	m.now = func() time.Time { return clock }

	a1, _ := m.Certificate("a.example")
	a2, _ := m.Certificate("A.Example")
	if a1 != a2 {
		t.Fatal("same name (case-insensitive) must hit the cache")
	}
	b, _ := m.Certificate("b.example")
	if b == a1 || b.Leaf.SerialNumber.Cmp(a1.Leaf.SerialNumber) == 0 {
		t.Fatal("different names must get different leaves and serials")
	}
	if b.PrivateKey != a1.PrivateKey {
		t.Fatal("all leaves must share the one leaf key")
	}

	clock = base.Add(5 * 24 * time.Hour) // 2 days left: still cached
	if c, _ := m.Certificate("a.example"); c != a1 {
		t.Fatal("leaf with >1 day left must be reused")
	}
	clock = base.Add(6*24*time.Hour + time.Hour) // < 1 day left
	a3, err := m.Certificate("a.example")
	if err != nil {
		t.Fatal(err)
	}
	if a3 == a1 || a3.Leaf.SerialNumber.Cmp(a1.Leaf.SerialNumber) == 0 {
		t.Fatal("leaf near expiry must be re-minted")
	}
	if !a3.Leaf.NotAfter.After(a1.Leaf.NotAfter) {
		t.Fatal("re-minted leaf must expire later")
	}
	if m.CacheLen() != 2 {
		t.Fatalf("cache len %d, want 2", m.CacheLen())
	}
}

func TestMintCacheBounded(t *testing.T) {
	tc := newTestCA(t, ecSEC1, time.Now().Add(testCADays*24*time.Hour))
	m, err := NewMinter(tc.ca, 7, 2)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := m.Certificate("a.example")
	b, _ := m.Certificate("b.example")
	if c, _ := m.Certificate("a.example"); c != a { // a is now most recent
		t.Fatal("a should be cached")
	}
	m.Certificate("c.example") // evicts b (least recently used)
	if m.CacheLen() != 2 {
		t.Fatalf("cache len %d, want 2", m.CacheLen())
	}
	if c, _ := m.Certificate("a.example"); c != a {
		t.Fatal("a should have survived eviction")
	}
	if c, _ := m.Certificate("b.example"); c == b {
		t.Fatal("b should have been evicted")
	}
}

func TestMintRejectsBadNames(t *testing.T) {
	tc := newTestCA(t, ecSEC1, time.Now().Add(testCADays*24*time.Hour))
	m, err := NewMinter(tc.ca, 7, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"", ".", "192.0.2.1", "2001:db8::1", "[::1]", "::ffff:10.0.0.1",
		"bad name.example", "a..b", "*.example.com", "-x\x00.example", strings.Repeat("a", 64) + ".example"} {
		if c, err := m.Certificate(n); err == nil {
			t.Fatalf("%q: minted %v", n, c.Leaf.DNSNames)
		}
	}
	if m.CacheLen() != 0 {
		t.Fatal("rejected names must not be cached")
	}
}

func TestRandomSerial(t *testing.T) {
	seen := map[string]bool{}
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	for i := 0; i < 64; i++ {
		s, err := randomSerial()
		if err != nil {
			t.Fatal(err)
		}
		if s.Sign() <= 0 || s.Cmp(limit) >= 0 || seen[s.String()] {
			t.Fatalf("bad serial %s", s)
		}
		seen[s.String()] = true
	}
}

// reloadOnSign wraps a CA signer and runs onSign once, inside the first Sign
// call: a ReloadCA that lands while a leaf is being signed by the old CA.
type reloadOnSign struct {
	crypto.Signer
	once   sync.Once
	onSign func()
}

func (r *reloadOnSign) Sign(rnd io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	r.once.Do(r.onSign)
	return r.Signer.Sign(rnd, digest, opts)
}

// A ReloadCA during an in-flight mint must not leave the old-CA leaf cached:
// it would keep serving the replaced CA for that name until the leaf expires
// (the CA-watch flake "matching pair after mismatch was not reloaded").
func TestReloadCADuringMintNeverCachesOldCALeaf(t *testing.T) {
	oldTC := newTestCA(t, ecPKCS8, time.Now().Add(testCADays*24*time.Hour))
	newTC := newTestCA(t, ecSEC1, time.Now().Add(testCADays*24*time.Hour))
	hooked := &CA{Cert: oldTC.ca.Cert, KeyID: oldTC.ca.KeyID}
	m, err := NewMinter(hooked, 7, 16)
	if err != nil {
		t.Fatal(err)
	}
	hooked.Signer = &reloadOnSign{Signer: oldTC.ca.Signer, onSign: func() { m.ReloadCA(newTC.ca) }}

	signedByNew := func(c *tls.Certificate) bool {
		return c.Leaf.CheckSignatureFrom(newTC.ca.Cert) == nil &&
			bytes.Equal(c.Certificate[1], newTC.ca.Cert.Raw)
	}
	first, err := m.Certificate("reload-race.example")
	if err != nil {
		t.Fatal(err)
	}
	if !signedByNew(first) {
		t.Fatalf("leaf returned after a reload during its mint is signed by %q, want the new CA %q",
			first.Leaf.Issuer.CommonName, newTC.ca.Cert.Subject.CommonName)
	}
	again, err := m.Certificate("reload-race.example")
	if err != nil {
		t.Fatal(err)
	}
	if !signedByNew(again) {
		t.Fatalf("cached leaf after reload is signed by %q, want the new CA %q",
			again.Leaf.Issuer.CommonName, newTC.ca.Cert.Subject.CommonName)
	}
}
