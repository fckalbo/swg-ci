package tlsbump

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
)

// testCRLHost stands in for SWG_DATA_IP (documentation range, never a lab address).
const testCRLHost = "192.0.2.10"

// inspectionCRLPathRE is INSPECTION_CRL_PATH_REGEX, the Envoy route match
// (at least 16 hex digits, no upper bound).
var inspectionCRLPathRE = regexp.MustCompile(`^/amastan/pki/[0-9a-f]{16,}\.crl$`)

var oidCRLDistributionPoints = asn1.ObjectIdentifier{2, 5, 29, 31}

// wantCRLPath spells the path out instead of using the constants, so a
// constant that drifts fails here.
func wantCRLPath(ca *CA) string {
	return "/amastan/pki/" + hex.EncodeToString(ca.KeyID) + ".crl"
}

func newCRLMinter(t *testing.T, ca *CA, host string, logs io.Writer) *Minter {
	t.Helper()
	m, err := NewMinter(ca, 7, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.EnableCRL(host, log.New(logs, "", 0)); err != nil {
		t.Fatalf("EnableCRL(%q): %v", host, err)
	}
	return m
}

// serveHealth sends one request target (raw, as on the wire) to the health handler.
func serveHealth(m *Minter, method, target string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	HealthHandler(m).ServeHTTP(rec, httptest.NewRequest(method, target, nil))
	return rec
}

func fetchCRL(t *testing.T, m *Minter, path string) *x509.RevocationList {
	t.Helper()
	rec := serveHealth(m, http.MethodGet, path)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET %s: %d %q", path, rec.Code, rec.Body.String())
	}
	crl, err := x509.ParseRevocationList(rec.Body.Bytes())
	if err != nil {
		t.Fatalf("parse CRL: %v", err)
	}
	return crl
}

func caTemplate(cn string, ku x509.KeyUsage) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn, Organization: []string{"AI-SWG"}},
		NotBefore:             time.Now().Add(-2 * time.Hour),
		NotAfter:              time.Now().Add(testCADays * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		MaxPathLenZero:        true,
		KeyUsage:              ku,
	}
}

// newCustomCA self-signs tmpl with signer and loads it through ParseCA.
func newCustomCA(t *testing.T, signer crypto.Signer, tmpl *x509.Certificate) *testCA {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, signer.Public(), signer)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	ca, err := ParseCA(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("ParseCA(%s): %v", tmpl.Subject.CommonName, err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	return &testCA{certPEM: certPEM, keyPEM: keyPEM, ca: ca, pool: pool}
}

func newP256(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func hasExtension(c *x509.Certificate, oid asn1.ObjectIdentifier) bool {
	for _, e := range c.Extensions {
		if e.Id.Equal(oid) {
			return true
		}
	}
	return false
}

// Test 1. Reproduces B10 at unit level: the leaf must name the CRL.
func TestLeafCarriesCRLDistributionPoint(t *testing.T) {
	if CRLPathPrefix != "/amastan/pki/" || CRLPathSuffix != ".crl" || CRLKeyIDHexMin != 16 {
		t.Fatalf("shared CRL path constants drifted: %q %q %d", CRLPathPrefix, CRLPathSuffix, CRLKeyIDHexMin)
	}
	tc := newTestCA(t, rsaPKCS8, time.Now().Add(testCADays*24*time.Hour))
	logs := &syncBuf{}
	m := newCRLMinter(t, tc.ca, testCRLHost, logs)
	now := time.Now()
	m.now = func() time.Time { return now }
	leaf := checkLeaf(t, tc, m, "example.com", "example.com", now)

	want := "http://192.0.2.10/amastan/pki/" + hex.EncodeToString(tc.ca.KeyID) + ".crl"
	if len(leaf.CRLDistributionPoints) != 1 || leaf.CRLDistributionPoints[0] != want {
		t.Fatalf("leaf CRL distribution points %q, want [%q]", leaf.CRLDistributionPoints, want)
	}
	if !inspectionCRLPathRE.MatchString(strings.TrimPrefix(want, "http://"+testCRLHost)) {
		t.Fatalf("CDP path of %q does not match the Envoy route regex", want)
	}
	for _, e := range leaf.Extensions {
		if e.Id.Equal(oidCRLDistributionPoints) && e.Critical {
			t.Fatal("CRL distribution points must not be critical")
		}
	}
	if strings.Contains(logs.String(), "ERROR") {
		t.Fatalf("capable CA logged an error: %s", logs.String())
	}

	// Key id length: exactly the 16-digit minimum, and far past it (no upper bound).
	for _, n := range []int{CRLKeyIDHexMin / 2, 65, 200} {
		tmpl := caTemplate("key id "+strconv.Itoa(2*n)+" hex", x509.KeyUsageCertSign|x509.KeyUsageCRLSign)
		tmpl.SubjectKeyId = bytes.Repeat([]byte{0x5c}, n)
		ktc := newCustomCA(t, newP256(t), tmpl)
		klogs := &syncBuf{}
		km := newCRLMinter(t, ktc.ca, testCRLHost, klogs)
		kleaf := checkLeaf(t, ktc, km, "long.example", "long.example", time.Now())
		path := wantCRLPath(ktc.ca)
		if len(kleaf.CRLDistributionPoints) != 1 || kleaf.CRLDistributionPoints[0] != "http://"+testCRLHost+path {
			t.Fatalf("%d-digit key id: CDP %q", 2*n, kleaf.CRLDistributionPoints)
		}
		if !inspectionCRLPathRE.MatchString(path) || strings.Contains(klogs.String(), "ERROR") {
			t.Fatalf("%d-digit key id: path %q, logs %q", 2*n, path, klogs.String())
		}
		if crl := fetchCRL(t, km, path); !bytes.Equal(crl.AuthorityKeyId, ktc.ca.KeyID) {
			t.Fatalf("%d-digit key id: CRL AKI %x", 2*n, crl.AuthorityKeyId)
		}
	}

	bad, err := NewMinter(tc.ca, 7, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"127.0.0.1", "0.0.0.0", "pki.example", "192.0.2.10:80"} {
		if err := bad.EnableCRL(h, log.New(io.Discard, "", 0)); err == nil {
			t.Fatalf("EnableCRL(%q) accepted", h)
		}
	}
}

// Test 2. No CRL host: no CDP, and the leaf is otherwise exactly today's.
func TestNoCRLHostMeansTodaysLeaf(t *testing.T) {
	tc := newTestCA(t, rsaPKCS8, time.Now().Add(testCADays*24*time.Hour))
	logs := &syncBuf{}
	m := newCRLMinter(t, tc.ca, "", logs)
	now := time.Now()
	m.now = func() time.Time { return now }
	leaf := checkLeaf(t, tc, m, "today.example", "today.example", now)
	if len(leaf.CRLDistributionPoints) != 0 || hasExtension(leaf, oidCRLDistributionPoints) {
		t.Fatalf("empty CRL host gave a CDP %q", leaf.CRLDistributionPoints)
	}
	if logs.String() != "" {
		t.Fatalf("empty CRL host must log nothing, got %q", logs.String())
	}
	if rec := serveHealth(m, http.MethodGet, wantCRLPath(tc.ca)); rec.Code != http.StatusNotFound {
		t.Fatalf("CRL served with no CRL host: %d", rec.Code)
	}

	// Today's extension set, in Go's order: KU, EKU, BC, AKI, SAN.
	var oids []string
	for _, e := range leaf.Extensions {
		oids = append(oids, e.Id.String())
	}
	if want := []string{"2.5.29.15", "2.5.29.37", "2.5.29.19", "2.5.29.35", "2.5.29.17"}; !reflect.DeepEqual(oids, want) {
		t.Fatalf("leaf extensions %v, want today's %v", oids, want)
	}

	// Same minter key, name and clock: the CDP leaf differs from the
	// no-host leaf only by the one CDP extension (serial and signature aside).
	plain, err := m.mint(tc.ca, "same.example", now, "")
	if err != nil {
		t.Fatal(err)
	}
	withCDP, err := m.mint(tc.ca, "same.example", now, "http://"+testCRLHost+wantCRLPath(tc.ca))
	if err != nil {
		t.Fatal(err)
	}
	p, c := plain.Leaf, withCDP.Leaf
	if !bytes.Equal(p.RawSubject, c.RawSubject) || !bytes.Equal(p.RawIssuer, c.RawIssuer) ||
		!p.NotBefore.Equal(c.NotBefore) || !p.NotAfter.Equal(c.NotAfter) ||
		!bytes.Equal(p.RawSubjectPublicKeyInfo, c.RawSubjectPublicKeyInfo) ||
		p.SignatureAlgorithm != c.SignatureAlgorithm || p.Version != c.Version {
		t.Fatal("CDP leaf differs from the no-host leaf outside the CDP extension")
	}
	var rest []pkix.Extension
	for _, e := range c.Extensions {
		if !e.Id.Equal(oidCRLDistributionPoints) {
			rest = append(rest, e)
		}
	}
	if len(c.Extensions) != len(p.Extensions)+1 || !reflect.DeepEqual(rest, p.Extensions) {
		t.Fatalf("CDP leaf extensions %v are not the no-host extensions %v plus one CDP", c.Extensions, p.Extensions)
	}
}

// Test 3. A CA that cannot sign the CRL: no CDP, one ERROR log, still mints.
func TestCANotAbleToSignCRLGetsNoCDP(t *testing.T) {
	noCRLSign := caTemplate("no cRLSign", x509.KeyUsageCertSign|x509.KeyUsageDigitalSignature)
	noKeyUsage := caTemplate("no keyUsage", 0)
	shortID := caTemplate("key id under 16 hex digits", x509.KeyUsageCertSign|x509.KeyUsageCRLSign)
	shortID.SubjectKeyId = bytes.Repeat([]byte{0xab}, CRLKeyIDHexMin/2-1)

	for _, tmpl := range []*x509.Certificate{noCRLSign, noKeyUsage, shortID} {
		t.Run(tmpl.Subject.CommonName, func(t *testing.T) {
			tc := newCustomCA(t, newP256(t), tmpl)
			logs := &syncBuf{}
			m := newCRLMinter(t, tc.ca, testCRLHost, logs)
			now := time.Now()
			m.now = func() time.Time { return now }
			for _, name := range []string{"a.example", "b.example", "c.example"} {
				leaf := checkLeaf(t, tc, m, name, name, now)
				if len(leaf.CRLDistributionPoints) != 0 || hasExtension(leaf, oidCRLDistributionPoints) {
					t.Fatalf("%s: CDP %q on a leaf from a CA that cannot sign the CRL", name, leaf.CRLDistributionPoints)
				}
			}
			if n := strings.Count(logs.String(), "ERROR"); n != 1 {
				t.Fatalf("want exactly one ERROR log, got %d: %q", n, logs.String())
			}
			if rec := serveHealth(m, http.MethodGet, wantCRLPath(tc.ca)); rec.Code != http.StatusNotFound {
				t.Fatalf("CRL served for a CA that cannot sign it: %d", rec.Code)
			}
		})
	}
}

// Test 4. The served CRL is empty, signed by the CA, and names it exactly.
func TestCRLIsEmptyAndSignedByCA(t *testing.T) {
	for _, kind := range []string{rsaPKCS8, ecPKCS8, ed25519P8} {
		t.Run(kind, func(t *testing.T) {
			tc := newTestCA(t, kind, time.Now().Add(testCADays*24*time.Hour))
			m := newCRLMinter(t, tc.ca, testCRLHost, io.Discard)
			now := time.Now()
			m.now = func() time.Time { return now }
			leaf := checkLeaf(t, tc, m, "example.com", "example.com", now)
			crl := fetchCRL(t, m, wantCRLPath(tc.ca))

			if err := crl.CheckSignatureFrom(tc.ca.Cert); err != nil {
				t.Fatalf("CRL signature: %v", err)
			}
			if len(crl.RevokedCertificateEntries) != 0 || len(crl.RevokedCertificates) != 0 {
				t.Fatal("CRL must be empty")
			}
			if !bytes.Equal(crl.RawIssuer, tc.ca.Cert.RawSubject) || !bytes.Equal(crl.RawIssuer, leaf.RawIssuer) {
				t.Fatal("CRL issuer must be the CA subject, byte for byte, and the leaf issuer")
			}
			if !bytes.Equal(crl.AuthorityKeyId, tc.ca.KeyID) || !bytes.Equal(crl.AuthorityKeyId, leaf.AuthorityKeyId) {
				t.Fatalf("CRL AKI %x, want CA key id %x", crl.AuthorityKeyId, tc.ca.KeyID)
			}
			if now.Before(crl.ThisUpdate) || !now.Before(crl.NextUpdate) {
				t.Fatalf("now %s outside [%s, %s)", now, crl.ThisUpdate, crl.NextUpdate)
			}
			wantThis := now.UTC().Truncate(time.Hour).Add(-time.Hour)
			if !crl.ThisUpdate.Equal(wantThis) || !crl.NextUpdate.Equal(wantThis.Add(7*24*time.Hour)) {
				t.Fatalf("thisUpdate %s nextUpdate %s, want %s and +7d", crl.ThisUpdate, crl.NextUpdate, wantThis)
			}
			if crl.Number == nil || crl.Number.Sign() <= 0 || crl.Number.Int64() != wantThis.Unix() {
				t.Fatalf("CRL number %v, want %d", crl.Number, wantThis.Unix())
			}
		})
	}

	// The parse path for a listed leaf, with a test-only CRL built on the same
	// issuer copy (the product CRL is always empty).
	tc := newTestCA(t, rsaPKCS8, time.Now().Add(testCADays*24*time.Hour))
	m := newCRLMinter(t, tc.ca, testCRLHost, io.Discard)
	leaf, err := m.Certificate("listed.example")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(1),
		ThisUpdate: now.Add(-time.Hour),
		NextUpdate: now.Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: leaf.Leaf.SerialNumber, RevocationTime: now.Add(-time.Minute)},
		},
	}, crlIssuer(tc.ca), tc.ca.Signer)
	if err != nil {
		t.Fatal(err)
	}
	listed, err := x509.ParseRevocationList(der)
	if err != nil {
		t.Fatal(err)
	}
	if err := listed.CheckSignatureFrom(tc.ca.Cert); err != nil {
		t.Fatal(err)
	}
	if len(listed.RevokedCertificateEntries) != 1 || listed.RevokedCertificateEntries[0].SerialNumber.Cmp(leaf.Leaf.SerialNumber) != 0 {
		t.Fatal("test-only CRL does not list the leaf serial")
	}
}

// Test 5. A legacy CA without SKI (certmgmt CAs before 577f9a8d) still gets a
// CRL whose AKI is the method-1 key id, the same as the leaf's AKI.
func TestCRLForLegacyCAWithoutSKI(t *testing.T) {
	// Go adds an SKI to every IsCA template, so write basicConstraints
	// (CA:TRUE, pathlen:0, critical, as crypto.py does) by hand.
	bc, err := asn1.Marshal(struct {
		IsCA       bool
		MaxPathLen int
	}{true, 0})
	if err != nil {
		t.Fatal(err)
	}
	tmpl := caTemplate("Amastan legacy CA", x509.KeyUsageCertSign|x509.KeyUsageCRLSign|x509.KeyUsageDigitalSignature)
	tmpl.IsCA, tmpl.BasicConstraintsValid, tmpl.MaxPathLenZero = false, false, false
	tmpl.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: bc}}
	tc := newCustomCA(t, sharedRSAKey(t), tmpl)
	if len(tc.ca.Cert.SubjectKeyId) != 0 || !tc.ca.Cert.IsCA {
		t.Fatalf("fixture must be a CA without SKI (ski=%x isCA=%v)", tc.ca.Cert.SubjectKeyId, tc.ca.Cert.IsCA)
	}
	method1, err := publicKeyID(tc.ca.Cert)
	if err != nil || !bytes.Equal(tc.ca.KeyID, method1) {
		t.Fatalf("KeyID %x, want method-1 %x (%v)", tc.ca.KeyID, method1, err)
	}
	// Go's precondition that the issuer copy works around.
	if _, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(1), ThisUpdate: time.Now(), NextUpdate: time.Now().Add(time.Hour),
	}, tc.ca.Cert, tc.ca.Signer); err == nil {
		t.Fatal("Go signed a CRL for an issuer without SKI; the issuer copy may be unnecessary")
	}

	m := newCRLMinter(t, tc.ca, testCRLHost, io.Discard)
	now := time.Now()
	m.now = func() time.Time { return now }
	leaf := checkLeaf(t, tc, m, "legacy.example", "legacy.example", now)
	if want := "http://" + testCRLHost + wantCRLPath(tc.ca); len(leaf.CRLDistributionPoints) != 1 || leaf.CRLDistributionPoints[0] != want {
		t.Fatalf("legacy CA leaf CDP %q, want %q", leaf.CRLDistributionPoints, want)
	}
	crl := fetchCRL(t, m, wantCRLPath(tc.ca))
	if err := crl.CheckSignatureFrom(tc.ca.Cert); err != nil {
		t.Fatalf("CRL signature: %v", err)
	}
	if !bytes.Equal(crl.AuthorityKeyId, method1) || !bytes.Equal(leaf.AuthorityKeyId, method1) {
		t.Fatalf("CRL AKI %x leaf AKI %x, want method-1 %x", crl.AuthorityKeyId, leaf.AuthorityKeyId, method1)
	}
	if !bytes.Equal(crl.RawIssuer, tc.ca.Cert.RawSubject) {
		t.Fatal("CRL issuer must be the CA subject")
	}
}

// Test 6. The CRL is re-signed in time and never served past nextUpdate;
// nextUpdate never outlives the CA.
func TestCRLRefreshAndNeverExpired(t *testing.T) {
	tc := newTestCA(t, ecPKCS8, time.Now().Add(testCADays*24*time.Hour))
	m := newCRLMinter(t, tc.ca, testCRLHost, io.Discard)
	path := wantCRLPath(tc.ca)
	t0 := time.Now()
	clock := t0
	m.now = func() time.Time { return clock }

	first := serveHealth(m, http.MethodGet, path).Body.Bytes()
	if again := serveHealth(m, http.MethodGet, path).Body.Bytes(); !bytes.Equal(first, again) {
		t.Fatal("same clock must serve the cached CRL (ECDSA re-signing would change the bytes)")
	}
	c1, err := x509.ParseRevocationList(first)
	if err != nil {
		t.Fatal(err)
	}
	clock = t0.Add(3 * 24 * time.Hour)
	c2 := fetchCRL(t, m, path)
	if !c2.ThisUpdate.After(c1.ThisUpdate) || c2.Number.Cmp(c1.Number) <= 0 {
		t.Fatalf("after 3 days: thisUpdate %s number %v, want later than %s / %v", c2.ThisUpdate, c2.Number, c1.ThisUpdate, c1.Number)
	}
	for clock = t0; clock.Before(t0.Add(9 * 24 * time.Hour)); clock = clock.Add(5*time.Hour + 17*time.Minute) {
		c := fetchCRL(t, m, path)
		if clock.Before(c.ThisUpdate) || !clock.Before(c.NextUpdate) {
			t.Fatalf("at %s served a CRL valid [%s, %s)", clock, c.ThisUpdate, c.NextUpdate)
		}
	}

	// A CA ending in 2 days: nextUpdate is clamped to it, and nothing is
	// served once it has passed.
	short := newTestCA(t, ecSEC1, time.Now().Add(2*24*time.Hour))
	caEnd := short.ca.Cert.NotAfter
	ms := newCRLMinter(t, short.ca, testCRLHost, io.Discard)
	spath := wantCRLPath(short.ca)
	clock = t0
	ms.now = func() time.Time { return clock }
	if c := fetchCRL(t, ms, spath); !c.NextUpdate.Equal(caEnd) {
		t.Fatalf("nextUpdate %s, want clamped to CA notAfter %s", c.NextUpdate, caEnd)
	}
	clock = caEnd.Add(-time.Minute)
	if c := fetchCRL(t, ms, spath); !clock.Before(c.NextUpdate) {
		t.Fatalf("served a CRL with nextUpdate %s at %s", c.NextUpdate, clock)
	}
	for _, at := range []time.Time{caEnd, caEnd.Add(time.Hour)} {
		clock = at
		if rec := serveHealth(ms, http.MethodGet, spath); rec.Code == http.StatusOK {
			t.Fatalf("served a CRL at %s, past nextUpdate %s", at, caEnd)
		}
	}
}

// Test 7. Two instances with the same CA and clock sign identical bytes (RSA).
func TestCRLDeterministicForRSA(t *testing.T) {
	tc := newTestCA(t, rsaPKCS8, time.Now().Add(testCADays*24*time.Hour))
	again, err := ParseCA(tc.certPEM, tc.keyPEM) // what a second process loads
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	m1 := newCRLMinter(t, tc.ca, testCRLHost, io.Discard)
	m2 := newCRLMinter(t, again, testCRLHost, io.Discard)
	m1.now = func() time.Time { return now }
	m2.now = func() time.Time { return now }
	b1 := serveHealth(m1, http.MethodGet, wantCRLPath(tc.ca)).Body.Bytes()
	b2 := serveHealth(m2, http.MethodGet, wantCRLPath(again)).Body.Bytes()
	if len(b1) == 0 || !bytes.Equal(b1, b2) {
		t.Fatalf("two instances signed different CRLs (%d / %d bytes)", len(b1), len(b2))
	}
}

// Test 8. ReloadCA moves the CRL (and the leaf CDP) to the new CA's key id.
func TestCRLFollowsReloadCA(t *testing.T) {
	far := time.Now().Add(testCADays * 24 * time.Hour)
	a := newTestCA(t, ecPKCS8, far)
	b := newTestCA(t, ecSEC1, far)
	logs := &syncBuf{}
	m := newCRLMinter(t, a.ca, testCRLHost, logs)
	pathA, pathB := wantCRLPath(a.ca), wantCRLPath(b.ca)
	if pathA == pathB {
		t.Fatal("fixture CAs share a key id")
	}
	if err := fetchCRL(t, m, pathA).CheckSignatureFrom(a.ca.Cert); err != nil {
		t.Fatal(err)
	}
	if rec := serveHealth(m, http.MethodGet, pathB); rec.Code != http.StatusNotFound {
		t.Fatalf("other CA path before reload: %d", rec.Code)
	}

	m.ReloadCA(b.ca)
	if rec := serveHealth(m, http.MethodGet, pathA); rec.Code != http.StatusNotFound {
		t.Fatalf("old CA path after reload: %d, want 404", rec.Code)
	}
	crl := fetchCRL(t, m, pathB)
	if err := crl.CheckSignatureFrom(b.ca.Cert); err != nil {
		t.Fatalf("CRL after reload not signed by the new CA: %v", err)
	}
	if !bytes.Equal(crl.AuthorityKeyId, b.ca.KeyID) {
		t.Fatal("CRL after reload names the old CA")
	}
	leaf := checkLeaf(t, b, m, "after.example", "after.example", time.Now())
	if want := "http://" + testCRLHost + pathB; len(leaf.CRLDistributionPoints) != 1 || leaf.CRLDistributionPoints[0] != want {
		t.Fatalf("leaf after reload CDP %q, want %q", leaf.CRLDistributionPoints, want)
	}

	// Reload to a CA that cannot sign the CRL: no CDP, no CRL, one ERROR.
	c := newCustomCA(t, newP256(t), caTemplate("no cRLSign", x509.KeyUsageCertSign))
	m.ReloadCA(c.ca)
	for _, p := range []string{pathA, pathB, wantCRLPath(c.ca)} {
		if rec := serveHealth(m, http.MethodGet, p); rec.Code != http.StatusNotFound {
			t.Fatalf("%s after reload to a CA without cRLSign: %d", p, rec.Code)
		}
	}
	if leaf := checkLeaf(t, c, m, "nocrl.example", "nocrl.example", time.Now()); len(leaf.CRLDistributionPoints) != 0 {
		t.Fatalf("CDP %q from a CA without cRLSign", leaf.CRLDistributionPoints)
	}
	if n := strings.Count(logs.String(), "ERROR"); n != 1 {
		t.Fatalf("want one ERROR for the incapable CA, got %d: %q", n, logs.String())
	}
}

// A ReloadCA while the old CA signs a CRL must not leave that CRL cached.
func TestReloadCADuringCRLSignNeverCachesOldCRL(t *testing.T) {
	far := time.Now().Add(testCADays * 24 * time.Hour)
	oldTC := newTestCA(t, ecPKCS8, far)
	newTC := newTestCA(t, ecSEC1, far)
	hooked := &CA{Cert: oldTC.ca.Cert, KeyID: oldTC.ca.KeyID}
	m := newCRLMinter(t, hooked, testCRLHost, io.Discard)
	hooked.Signer = &reloadOnSign{Signer: oldTC.ca.Signer, onSign: func() { m.ReloadCA(newTC.ca) }}

	// The reload lands during this signature: the raced old-CA CRL is not served either.
	if rec := serveHealth(m, http.MethodGet, wantCRLPath(oldTC.ca)); rec.Code != http.StatusNotFound {
		t.Fatalf("old CA CRL served by the request the reload raced: %d", rec.Code)
	}
	if rec := serveHealth(m, http.MethodGet, wantCRLPath(oldTC.ca)); rec.Code != http.StatusNotFound {
		t.Fatalf("old CA CRL still served after the reload: %d", rec.Code)
	}
	if err := fetchCRL(t, m, wantCRLPath(newTC.ca)).CheckSignatureFrom(newTC.ca.Cert); err != nil {
		t.Fatalf("new CA CRL: %v", err)
	}
}

// A minter always has a logger, so a ReloadCA that logs never needs EnableCRL first.
func TestNewMinterHasLogger(t *testing.T) {
	tc := newTestCA(t, ecPKCS8, time.Now().Add(testCADays*24*time.Hour))
	m, err := NewMinter(tc.ca, 7, 0)
	if err != nil {
		t.Fatal(err)
	}
	if m.log == nil {
		t.Fatal("NewMinter left the logger nil")
	}
}

// Test 9. The CRL on the health listener: methods, headers, exact path only.
func TestCRLHandler(t *testing.T) {
	tc := newTestCA(t, rsaPKCS8, time.Now().Add(testCADays*24*time.Hour))
	m := newCRLMinter(t, tc.ca, testCRLHost, io.Discard)
	path := wantCRLPath(tc.ca)
	srv := httptest.NewServer(HealthHandler(m))
	defer srv.Close()

	resp, err := http.Get(srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/pkix-crl" {
		t.Fatalf("GET %d %q", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	if resp.Header.Get("Content-Length") != strconv.Itoa(len(body)) || len(body) == 0 {
		t.Fatalf("Content-Length %q for %d bytes", resp.Header.Get("Content-Length"), len(body))
	}
	if _, err := x509.ParseRevocationList(body); err != nil {
		t.Fatal(err)
	}

	resp, err = http.Head(srv.URL + path)
	if err != nil {
		t.Fatal(err)
	}
	head, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "application/pkix-crl" ||
		resp.Header.Get("Content-Length") != strconv.Itoa(len(body)) || len(head) != 0 {
		t.Fatalf("HEAD %d %q len=%q body=%d", resp.StatusCode, resp.Header.Get("Content-Type"), resp.Header.Get("Content-Length"), len(head))
	}

	for _, method := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		rec := serveHealth(m, method, path)
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET, HEAD" {
			t.Fatalf("%s: %d Allow=%q", method, rec.Code, rec.Header().Get("Allow"))
		}
	}

	id := hex.EncodeToString(tc.ca.KeyID)
	other := strings.Repeat("0", len(id))
	for _, target := range []string{
		"/amastan/pki/" + other + ".crl",
		"/amastan/pki/" + id + "00.crl",           // longer: only the exact id is served
		"/amastan/pki/" + id[:len(id)-2] + ".crl", // shorter
		"/amastan/pki/" + id[:CRLKeyIDHexMin] + ".crl",
		"/amastan/pki/" + strings.Repeat(id, 10) + ".crl",
		"/amastan/pki/" + strings.ToUpper(id) + ".crl",
		"/amastan/pki/../pki/" + id + ".crl",
		"/amastan/pki/" + id + ".crl/..",
		"/amastan/pki/./" + id + ".crl",
		"/amastan/pki/%2e%2e/pki/" + id + ".crl",
		"/amastan/pki/" + id + "%2ecrl",
		"/amastan/pki/" + id + ".crl/x",
		"/amastan/pki/" + id,
		"/amastan/pki/" + id + ".CRL",
		"/amastan/pki/",
		"/amastan/pki//" + id + ".crl",
		// A query string is refused here too, as by the Envoy :path match and Wasm.
		path + "?x",
		path + "?",
		path + "?a=b",
		path + "?" + id,
	} {
		if rec := serveHealth(m, http.MethodGet, target); rec.Code != http.StatusNotFound {
			t.Fatalf("GET %s: %d, want 404", target, rec.Code)
		}
	}

	// /healthz is unchanged.
	if rec := serveHealth(m, http.MethodGet, "/healthz"); rec.Code != http.StatusOK || rec.Body.String() != "ok" {
		t.Fatalf("healthz %d %q", rec.Code, rec.Body.String())
	}
	if rec := serveHealth(m, http.MethodPost, "/healthz"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST healthz %d", rec.Code)
	}

	// CRL never enabled on this minter: 404.
	plain, err := NewMinter(tc.ca, 7, 0)
	if err != nil {
		t.Fatal(err)
	}
	if rec := serveHealth(plain, http.MethodGet, path); rec.Code != http.StatusNotFound {
		t.Fatalf("CRL served without EnableCRL: %d", rec.Code)
	}
}
