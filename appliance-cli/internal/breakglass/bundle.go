// Package breakglass implements vendor-signed, time-boxed support SSH access.
package breakglass

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
)

const BundleVersion = 1

// Bundle is the signed JSON payload (canonical bytes are what the vendor signs).
type Bundle struct {
	Version       int    `json:"version"`
	ApplianceID   string `json:"appliance_id"`
	CaseID        string `json:"case_id"`
	SupportPubkey string `json:"support_pubkey"`
	NotBefore     string `json:"not_before"`
	NotAfter      string `json:"not_after"`
	IssuedAt      string `json:"issued_at"`
	Nonce         string `json:"nonce"`
}

// CanonicalBytes returns deterministic JSON bytes for signature verification.
func (b *Bundle) CanonicalBytes() ([]byte, error) {
	if b == nil {
		return nil, errors.New("nil bundle")
	}
	// Struct field order fixes key order in encoding/json.
	return json.Marshal(b)
}

// SigPathForBundle returns the detached signature path for a bundle JSON path.
func SigPathForBundle(jsonPath string) string {
	if strings.HasSuffix(jsonPath, ".json") {
		return strings.TrimSuffix(jsonPath, ".json") + ".sig"
	}
	return jsonPath + ".sig"
}

// LoadBundleFile reads bundle JSON from path.
func LoadBundleFile(path string) (*Bundle, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var b Bundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, fmt.Errorf("bundle json: %w", err)
	}
	return &b, nil
}

// LoadDetachedSignature reads a base64 detached signature file.
func LoadDetachedSignature(path string) ([]byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	s := strings.TrimSpace(string(raw))
	if s == "" {
		return nil, errors.New("empty signature file")
	}
	sig, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("signature base64: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("signature length %d, want %d", len(sig), ed25519.SignatureSize)
	}
	return sig, nil
}

// WriteDetachedSignature writes signature bytes as base64 to path (mode 0600).
func WriteDetachedSignature(path string, sig []byte) error {
	line := base64.StdEncoding.EncodeToString(sig) + "\n"
	return os.WriteFile(path, []byte(line), 0o600)
}

// LoadVendorPublicKey loads an ed25519 public key from PEM (SPKI).
func LoadVendorPublicKey(path string) (ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("vendor public key: no PEM block")
	}
	if block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("vendor public key: unexpected PEM type %q", block.Type)
	}
	pubAny, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := pubAny.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("vendor public key is not ed25519")
	}
	return pub, nil
}

// VerifyBundleSignature checks detached sig over canonical bundle bytes.
func VerifyBundleSignature(b *Bundle, sig []byte, vendorPub ed25519.PublicKey) error {
	payload, err := b.CanonicalBytes()
	if err != nil {
		return err
	}
	if !ed25519.Verify(vendorPub, payload, sig) {
		return errors.New("invalid signature")
	}
	return nil
}

// SignBundle signs canonical bytes with vendor private key PEM file.
func SignBundle(b *Bundle, vendorPrivPEMPath string) ([]byte, error) {
	raw, err := os.ReadFile(vendorPrivPEMPath)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("vendor private key: no PEM block")
	}
	if block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("vendor private key: unexpected PEM type %q", block.Type)
	}
	priv, err := parseEd25519PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	payload, err := b.CanonicalBytes()
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(priv, payload), nil
}

func parseEd25519PrivateKey(der []byte) (ed25519.PrivateKey, error) {
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("private key is not ed25519")
	}
	return priv, nil
}
