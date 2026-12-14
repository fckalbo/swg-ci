// Package pin is the appliance trust anchor an enrolled agent takes from its install bundle
// (F-002): the SHA-256 of the bundle CA and the appliance box public key (Ed25519). It comes from
// files the installer copied next to the agent binaries, never from the network. A CA or a
// software package from desired state is used only when the pinned box key signed it.
package pin

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// BundleCAFile and BundleBoxKeyFile are the bundle files the pin is taken from. The appliance
	// writes both into the Windows bundle (ca.crt: its CA; box-public-key.pem: its box key, PEM
	// SubjectPublicKeyInfo) and Install-SWG-Agent.ps1 copies them next to the agent binaries.
	BundleCAFile     = "ca.crt"
	BundleBoxKeyFile = "box-public-key.pem"

	// SourceEnrol: pinned by `enroll` from the bundle. SourceAgentUpdate: an agent enrolled before
	// the pin existed took it from its installed bundle when the new binary first started.
	SourceEnrol       = "enrol"
	SourceAgentUpdate = "agent_update"
)

// Pin is what state.json keeps (DPAPI-protected on Windows, like device_token_enc).
type Pin struct {
	CASHA256     string `json:"ca_sha256"`      // lowercase hex SHA-256 of the bundle CA (DER)
	BoxKeyPEM    string `json:"box_key_pem"`    // the box public key, PEM SubjectPublicKeyInfo
	BoxKeySHA256 string `json:"box_key_sha256"` // lowercase hex SHA-256 of its DER
	Source       string `json:"source,omitempty"`
	PinnedAt     string `json:"pinned_at,omitempty"`

	// NextCAPEM is a CA the pinned box key signed for a rotation, not yet seen on :8443 (W2-PF15,
	// CTO ruling 23). Until a verified exchange with a leaf it issued, the control plane trusts
	// {pinned CA, next CA}; then it becomes the pinned CA (Promote).
	NextCAPEM string `json:"next_ca_pem,omitempty"`
	// CAInstalledByAgent: the pinned CA came in as a next CA, so the agent put it in the trust
	// store and may take it out when the next rotation replaces it. False for the bundle CA, which
	// the installer put there.
	CAInstalledByAgent bool `json:"ca_installed_by_agent,omitempty"`
}

// Refusal is something the agent will not use: a CA, package or control address the pinned key
// did not sign, or an unsigned section that did not arrive over the pinned HTTPS channel. Code is
// reported in the ack (refused[]).
type Refusal struct {
	Code   string // "ca:unsigned", "software:chrome:bad_signature", "network:unauthenticated", ...
	Reason string
}

func (r *Refusal) Error() string {
	if r.Reason == "" {
		return "refused " + r.Code
	}
	return "refused " + r.Code + ": " + r.Reason
}

// FromBundle builds a pin from the bundle CA (PEM certificate) and box key (PEM SPKI, Ed25519).
func FromBundle(caPEM, boxKeyPEM []byte, source string) (Pin, error) {
	caSum, err := certSHA256(caPEM)
	if err != nil {
		return Pin{}, fmt.Errorf("bundle %s: %w", BundleCAFile, err)
	}
	_, der, err := parseBoxKey(boxKeyPEM)
	if err != nil {
		return Pin{}, fmt.Errorf("bundle %s: %w", BundleBoxKeyFile, err)
	}
	return Pin{
		CASHA256:     caSum,
		BoxKeyPEM:    string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		BoxKeySHA256: hexSHA256(der),
		Source:       source,
		PinnedAt:     time.Now().UTC().Format(time.RFC3339),
	}, nil
}

// FromBundleDir reads BundleCAFile and BundleBoxKeyFile from dir (the agent install directory).
func FromBundleDir(dir, source string) (Pin, error) {
	if strings.TrimSpace(dir) == "" {
		return Pin{}, fmt.Errorf("no bundle directory")
	}
	if err := AssertBundleFilesSecure(dir); err != nil {
		return Pin{}, fmt.Errorf("bundle integrity: %w", err)
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, BundleCAFile))
	if err != nil {
		return Pin{}, fmt.Errorf("bundle %s: %w", BundleCAFile, err)
	}
	keyPEM, err := os.ReadFile(filepath.Join(dir, BundleBoxKeyFile))
	if err != nil {
		return Pin{}, fmt.Errorf("bundle %s: %w", BundleBoxKeyFile, err)
	}
	return FromBundle(caPEM, keyPEM, source)
}

// Validate re-checks a stored pin: an Ed25519 key that matches its recorded hash, a 64-hex CA hash.
func (p Pin) Validate() error {
	_, der, err := parseBoxKey([]byte(p.BoxKeyPEM))
	if err != nil {
		return fmt.Errorf("pin box key: %w", err)
	}
	if hexSHA256(der) != p.BoxKeySHA256 {
		return fmt.Errorf("pin box key does not match its recorded hash")
	}
	if b, err := hex.DecodeString(p.CASHA256); err != nil || len(b) != sha256.Size || normHex(p.CASHA256) != p.CASHA256 {
		return fmt.Errorf("pin CA hash is malformed")
	}
	if p.NextCAPEM != "" {
		if _, err := certSHA256([]byte(p.NextCAPEM)); err != nil {
			return fmt.Errorf("pin next CA: %w", err)
		}
	}
	return nil
}

// NextCASHA256 is the SHA-256 of the next CA, empty when none is staged.
func (p Pin) NextCASHA256() string {
	if p.NextCAPEM == "" {
		return ""
	}
	sum, err := certSHA256([]byte(p.NextCAPEM))
	if err != nil {
		return ""
	}
	return sum
}

// WithNextCA returns the pin with caPEM staged as its next CA. Only for a CA the pinned box key
// signed. The PEM must be exactly one currently-valid CA certificate (CheckNextCAPEM). The pinned
// CA and the box key do not change.
func (p Pin) WithNextCA(caPEM []byte) (Pin, error) {
	if err := CheckNextCAPEM(caPEM); err != nil {
		return Pin{}, err
	}
	p.NextCAPEM = string(caPEM)
	return p, nil
}

// CheckNextCAPEM refuses a staged next-CA PEM that is not exactly one certificate, not a CA
// (BasicConstraintsValid && IsCA), or outside its validity window. Refusal codes "ca_next:…".
// Matches what the appliance mints (scripts/runtime/certmgmt/crypto.py generate_ca_pem:
// BasicConstraints(ca=True, path_length=0)).
func CheckNextCAPEM(raw []byte) error {
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return &Refusal{Code: "ca_next:bad_pem", Reason: "no PEM certificate"}
	}
	for {
		var next *pem.Block
		next, rest = pem.Decode(rest)
		if next == nil {
			break
		}
		if next.Type == "CERTIFICATE" {
			return &Refusal{Code: "ca_next:multi_cert", Reason: "more than one certificate in the PEM"}
		}
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return &Refusal{Code: "ca_next:bad_pem", Reason: err.Error()}
	}
	if !cert.BasicConstraintsValid || !cert.IsCA {
		return &Refusal{Code: "ca_next:not_ca", Reason: "not a CA certificate"}
	}
	now := time.Now()
	if now.Before(cert.NotBefore) {
		return &Refusal{Code: "ca_next:not_yet_valid", Reason: "certificate not yet valid"}
	}
	if now.After(cert.NotAfter) {
		return &Refusal{Code: "ca_next:expired", Reason: "certificate expired"}
	}
	return nil
}

// Promote returns the pin with its next CA as the pinned CA (installed by the agent) and no next
// CA. The box key does not change.
func (p Pin) Promote() (Pin, error) {
	if p.NextCAPEM == "" {
		return Pin{}, fmt.Errorf("no next CA to promote")
	}
	next, err := p.WithCA([]byte(p.NextCAPEM))
	if err != nil {
		return Pin{}, err
	}
	next.NextCAPEM, next.CAInstalledByAgent = "", true
	return next, nil
}

// CertSHA256 is the lowercase hex SHA-256 of the DER of the first PEM certificate.
func CertSHA256(pemBytes []byte) (string, error) {
	return certSHA256(pemBytes)
}

// MatchEnrol compares the fingerprints of the enrol answer with the bundle pin (hex; colons and
// case ignored). Missing fingerprints are a mismatch: enrolment against an appliance that does not
// name its CA and box key is aborted.
func (p Pin) MatchEnrol(caSHA256, boxKeySHA256 string) error {
	ca, box := normHex(caSHA256), normHex(boxKeySHA256)
	if ca == "" || box == "" {
		return fmt.Errorf("the enrol answer carries no appliance fingerprints")
	}
	if ca != p.CASHA256 {
		return fmt.Errorf("the appliance CA %s is not the bundle CA %s", ca, p.CASHA256)
	}
	if box != p.BoxKeySHA256 {
		return fmt.Errorf("the appliance key %s is not the bundle key %s", box, p.BoxKeySHA256)
	}
	return nil
}

// WithCA returns the pin with its CA moved to caPEM (used by Promote).
func (p Pin) WithCA(caPEM []byte) (Pin, error) {
	sum, err := certSHA256(caPEM)
	if err != nil {
		return Pin{}, err
	}
	p.CASHA256 = sum
	return p, nil
}

func (p Pin) publicKey() (ed25519.PublicKey, error) {
	pub, _, err := parseBoxKey([]byte(p.BoxKeyPEM))
	return pub, err
}

func parseBoxKey(raw []byte) (ed25519.PublicKey, []byte, error) {
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "PUBLIC KEY" {
		return nil, nil, fmt.Errorf("no PEM public key")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, nil, err
	}
	pub, ok := key.(ed25519.PublicKey)
	if !ok {
		return nil, nil, fmt.Errorf("not an Ed25519 key")
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, nil, err
	}
	return pub, der, nil
}

func certSHA256(raw []byte) (string, error) {
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return "", fmt.Errorf("no PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", err
	}
	return hexSHA256(cert.Raw), nil
}

func hexSHA256(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func normHex(s string) string {
	return strings.ToLower(strings.ReplaceAll(strings.TrimSpace(s), ":", ""))
}
