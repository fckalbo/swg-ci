package tlsbump

import (
	"container/list"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// DefaultCacheSize bounds the number of cached leaves.
const DefaultCacheSize = 4096

// remintBefore: a cached leaf with less validity left than this is re-minted.
const remintBefore = 24 * time.Hour

// Minter issues and caches per-SNI leaf certificates signed by the CA.
type Minter struct {
	ca       *CA
	leafKey  *ecdsa.PrivateKey
	validity time.Duration
	maxSize  int
	now      func() time.Time

	mu sync.Mutex
	// caGen counts ReloadCA calls. A leaf minted under an older generation is
	// never cached: it would keep serving the replaced CA after a reload.
	caGen uint64
	lru   *list.List // front = most recently used; values are *cacheEntry
	items map[string]*list.Element

	// CRL (crl.go). crlHost "" = no CDP and no CRL. cdp is the CDP URL for
	// ca, "" when ca cannot sign the CRL. crl is ca's last signed CRL.
	crlHost string
	cdp     string
	crl     *signedCRL
	log     *log.Logger
}

type cacheEntry struct {
	name string
	cert *tls.Certificate
}

// NewMinter creates a Minter with one fresh ECDSA P-256 key shared by every leaf.
func NewMinter(ca *CA, leafDays, cacheSize int) (*Minter, error) {
	if ca == nil {
		return nil, errors.New("nil CA")
	}
	if leafDays < 1 {
		return nil, fmt.Errorf("leaf validity must be >= 1 day, got %d", leafDays)
	}
	if cacheSize < 1 {
		cacheSize = DefaultCacheSize
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key: %w", err)
	}
	return &Minter{
		ca:       ca,
		leafKey:  key,
		validity: time.Duration(leafDays) * 24 * time.Hour,
		maxSize:  cacheSize,
		now:      time.Now,
		lru:      list.New(),
		items:    make(map[string]*list.Element),
		log:      log.Default(),
	}, nil
}

// GetCertificate is the tls.Config hook.
func (m *Minter) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	return m.Certificate(hello.ServerName)
}

// Certificate returns a cached or freshly minted leaf+CA chain for serverName.
func (m *Minter) Certificate(serverName string) (*tls.Certificate, error) {
	name, err := NormalizeSNI(serverName)
	if err != nil {
		return nil, err
	}
	now := m.now()
	for attempt := 1; ; attempt++ {
		m.mu.Lock()
		if el, ok := m.items[name]; ok {
			e := el.Value.(*cacheEntry)
			if e.cert.Leaf.NotAfter.Sub(now) >= remintBefore {
				m.lru.MoveToFront(el)
				m.mu.Unlock()
				return e.cert, nil
			}
		}
		ca, gen, cdp := m.ca, m.caGen, m.cdp
		m.mu.Unlock()

		// Mint outside the lock: an RSA-4096 signature is slow and names are
		// independent. Two racing mints for one name are harmless; last one wins.
		cert, err := m.mint(ca, name, now, cdp)
		if err != nil {
			return nil, err
		}
		m.mu.Lock()
		if gen == m.caGen {
			m.storeLocked(name, cert)
			m.mu.Unlock()
			return cert, nil
		}
		m.mu.Unlock()
		// ReloadCA ran while this leaf was being signed by the old CA: caching it
		// would undo the reload for this name until the leaf expires. Re-mint
		// under the new CA; after repeated reloads, serve this one uncached.
		if attempt >= 3 {
			return cert, nil
		}
	}
}

// storeLocked caches cert for name. m.mu must be held.
func (m *Minter) storeLocked(name string, cert *tls.Certificate) {
	if el, ok := m.items[name]; ok {
		el.Value.(*cacheEntry).cert = cert
		m.lru.MoveToFront(el)
	} else {
		m.items[name] = m.lru.PushFront(&cacheEntry{name: name, cert: cert})
		for m.lru.Len() > m.maxSize {
			old := m.lru.Back()
			m.lru.Remove(old)
			delete(m.items, old.Value.(*cacheEntry).name)
		}
	}
}

// ReloadCA swaps the signing CA and drops cached leaves and the cached CRL
// (no process restart).
func (m *Minter) ReloadCA(ca *CA) {
	m.mu.Lock()
	m.ca = ca
	m.caGen++
	m.lru.Init()
	m.items = make(map[string]*list.Element)
	err := m.resetCRLLocked()
	cdp := m.cdp
	m.mu.Unlock()
	m.logCRL(cdp, err)
}

// hasCA reports whether ca carries the certificate the minter signs with now.
// ParseCA already checked the key matches the certificate, so an equal
// certificate is the same pair.
func (m *Minter) hasCA(ca *CA) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.ca.Cert.Equal(ca.Cert)
}

// CacheLen reports the number of cached leaves.
func (m *Minter) CacheLen() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lru.Len()
}

// mint signs a leaf for name; cdp "" gives no CRL Distribution Point.
func (m *Minter) mint(ca *CA, name string, now time.Time, cdp string) (*tls.Certificate, error) {
	caCert := ca.Cert
	notAfter := now.Add(m.validity)
	if caCert.NotAfter.Before(notAfter) {
		notAfter = caCert.NotAfter
	}
	if !notAfter.After(now) {
		return nil, fmt.Errorf("CA certificate expired at %s", caCert.NotAfter.UTC().Format(time.RFC3339))
	}
	notBefore := now.Add(-time.Hour)
	if notBefore.Before(caCert.NotBefore) {
		notBefore = caCert.NotBefore
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: name},
		DNSNames:              []string{name},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		AuthorityKeyId:        ca.KeyID,
	}
	if cdp != "" {
		tmpl.CRLDistributionPoints = []string{cdp}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &m.leafKey.PublicKey, ca.Signer)
	if err != nil {
		return nil, fmt.Errorf("sign leaf for %s: %w", name, err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse minted leaf: %w", err)
	}
	return &tls.Certificate{
		Certificate: [][]byte{der, caCert.Raw},
		PrivateKey:  m.leafKey,
		Leaf:        leaf,
	}, nil
}

func randomSerial() (*big.Int, error) {
	var b [16]byte
	for {
		if _, err := rand.Read(b[:]); err != nil {
			return nil, fmt.Errorf("serial: %w", err)
		}
		if s := new(big.Int).SetBytes(b[:]); s.Sign() > 0 {
			return s, nil
		}
	}
}

// NormalizeSNI lower-cases and validates a TLS server name. Empty names and
// IP literals are rejected: a leaf is only ever minted for a DNS name.
func NormalizeSNI(serverName string) (string, error) {
	name := strings.ToLower(strings.TrimSuffix(serverName, "."))
	if name == "" {
		return "", errors.New("client sent no SNI")
	}
	if _, err := netip.ParseAddr(strings.Trim(name, "[]")); err == nil {
		return "", fmt.Errorf("SNI %q is an IP literal", serverName)
	}
	if len(name) > 253 {
		return "", errors.New("SNI longer than 253 bytes")
	}
	for _, label := range strings.Split(name, ".") {
		if label == "" || len(label) > 63 {
			return "", fmt.Errorf("SNI %q has an invalid label", serverName)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return "", fmt.Errorf("SNI %q contains invalid characters", serverName)
			}
		}
	}
	return name, nil
}
