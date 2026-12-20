package tlsbump

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"math/big"
	"time"
)

// CRL path served on the health listener and named by every leaf's CRL
// Distribution Point: CRLPathPrefix + lowercase hex CA key id (at least
// CRLKeyIDHexMin digits, no upper bound) + CRLPathSuffix. The same values live
// in the Wasm filter (INSPECTION_CRL_PATH_*) and the Envoy renderer
// (INSPECTION_CRL_PATH_REGEX); change all three together.
const (
	CRLPathPrefix  = "/amastan/pki/"
	CRLPathSuffix  = ".crl"
	CRLKeyIDHexMin = 16
)

// crlLifetime is nextUpdate - thisUpdate (clamped to the CA notAfter).
const crlLifetime = 7 * 24 * time.Hour

// The CRL is always empty: no inspected leaf is ever revoked. It only lets
// strict clients (Schannel with a revocation check) finish that check. It is
// a pure function of the CA and the current hour, so two instances with the
// same CA and clock serve identical bytes (RSA signatures are deterministic).
type signedCRL struct {
	der        []byte
	thisUpdate time.Time
	nextUpdate time.Time
}

// crlThisUpdate is the current UTC hour minus one hour.
func crlThisUpdate(now time.Time) time.Time {
	return now.UTC().Truncate(time.Hour).Add(-time.Hour)
}

// servable: signed for the current hour and not past nextUpdate.
func (c *signedCRL) servable(now time.Time) bool {
	return c != nil && c.thisUpdate.Equal(crlThisUpdate(now)) && now.Before(c.nextUpdate)
}

func crlPath(ca *CA) string {
	return CRLPathPrefix + hex.EncodeToString(ca.KeyID) + CRLPathSuffix
}

// crlCapable returns why ca cannot sign a CRL a client would accept at the
// served path, or nil.
func crlCapable(ca *CA) error {
	if ca.Cert.KeyUsage&x509.KeyUsageCRLSign == 0 {
		return errors.New("CA keyUsage lacks cRLSign")
	}
	if n := 2 * len(ca.KeyID); n < CRLKeyIDHexMin {
		return fmt.Errorf("CA key id is %d hex digits, fewer than %d", n, CRLKeyIDHexMin)
	}
	return nil
}

// cdpFor is the CRL Distribution Point leaves signed by ca carry: "" when
// host is "" (CRL off) or, with the reason, when ca cannot sign the CRL.
func cdpFor(host string, ca *CA) (string, error) {
	if host == "" {
		return "", nil
	}
	if err := crlCapable(ca); err != nil {
		return "", err
	}
	return "http://" + host + crlPath(ca), nil
}

// crlIssuer is a copy of the CA certificate whose SubjectKeyId is ca.KeyID:
// CreateRevocationList takes the AKI from it and refuses an issuer without
// one, which legacy CAs (no SKI extension) are.
func crlIssuer(ca *CA) *x509.Certificate {
	issuer := *ca.Cert
	issuer.SubjectKeyId = ca.KeyID
	return &issuer
}

func buildCRL(ca *CA, now time.Time) (*signedCRL, error) {
	thisUpdate := crlThisUpdate(now)
	nextUpdate := thisUpdate.Add(crlLifetime)
	if ca.Cert.NotAfter.Before(nextUpdate) {
		nextUpdate = ca.Cert.NotAfter
	}
	if !now.Before(nextUpdate) {
		return nil, fmt.Errorf("CA certificate expired at %s", ca.Cert.NotAfter.UTC().Format(time.RFC3339))
	}
	der, err := x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number:     big.NewInt(thisUpdate.Unix()),
		ThisUpdate: thisUpdate,
		NextUpdate: nextUpdate,
	}, crlIssuer(ca), ca.Signer)
	if err != nil {
		return nil, fmt.Errorf("sign CRL: %w", err)
	}
	return &signedCRL{der: der, thisUpdate: thisUpdate, nextUpdate: nextUpdate}, nil
}

// CRL returns the DER CRL for an escaped request path. ok is false when path
// is not the current CA's CRL path, the CRL is off, or the CA was replaced
// while signing; err is set when the CA cannot sign it.
func (m *Minter) CRL(path string) (der []byte, ok bool, err error) {
	now := m.now()
	m.mu.Lock()
	ca, gen, cdp, cur := m.ca, m.caGen, m.cdp, m.crl
	m.mu.Unlock()
	if cdp == "" || path != crlPath(ca) {
		return nil, false, nil
	}
	if cur.servable(now) {
		return cur.der, true, nil
	}
	// Sign outside the lock, as mint does; racing signers are harmless.
	c, err := buildCRL(ca, now)
	if err != nil {
		return nil, true, err
	}
	m.mu.Lock()
	current := gen == m.caGen
	if current {
		m.crl = c
	}
	m.mu.Unlock()
	if !current { // the CA was replaced while signing: neither cached nor served
		return nil, false, nil
	}
	return c.der, true, nil
}

// EnableCRL makes leaves minted from now on carry the CRL Distribution Point
// http://<host>/amastan/pki/<CA key id>.crl, and CRL serve that empty CRL.
// host "" leaves the leaves exactly as before. A CA that cannot sign the CRL
// gets no CDP and one ERROR log; leaves are still minted. Call before serving.
func (m *Minter) EnableCRL(host string, logger *log.Logger) error {
	if host != "" {
		if err := checkCRLHost(host); err != nil {
			return fmt.Errorf("CRL host %w", err)
		}
	}
	if logger == nil {
		logger = log.Default()
	}
	m.mu.Lock()
	m.crlHost, m.log = host, logger
	err := m.resetCRLLocked()
	cdp := m.cdp
	m.mu.Unlock()
	m.logCRL(cdp, err)
	return nil
}

// resetCRLLocked recomputes the CDP for m.ca and drops the cached CRL.
// m.mu must be held.
func (m *Minter) resetCRLLocked() error {
	m.crl = nil
	cdp, err := cdpFor(m.crlHost, m.ca)
	m.cdp = cdp
	return err
}

func (m *Minter) logCRL(cdp string, err error) {
	switch {
	case err != nil:
		m.log.Printf("tls-bump: ERROR CA cannot sign the CRL (%v); leaves carry no CRL distribution point", err)
	case cdp != "":
		m.log.Printf("tls-bump: leaves carry CRL distribution point %s", cdp)
	}
}
