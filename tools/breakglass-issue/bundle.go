package main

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
	"time"
)

const bundleVersion = 1

type bundle struct {
	Version       int    `json:"version"`
	ApplianceID   string `json:"appliance_id"`
	CaseID        string `json:"case_id"`
	SupportPubkey string `json:"support_pubkey"`
	NotBefore     string `json:"not_before"`
	NotAfter      string `json:"not_after"`
	IssuedAt      string `json:"issued_at"`
	Nonce         string `json:"nonce"`
}

func (b *bundle) canonicalBytes() ([]byte, error) {
	return json.Marshal(b)
}

func sigPathForBundle(jsonPath string) string {
	if strings.HasSuffix(jsonPath, ".json") {
		return strings.TrimSuffix(jsonPath, ".json") + ".sig"
	}
	return jsonPath + ".sig"
}

func writeDetachedSignature(path string, sig []byte) error {
	line := base64.StdEncoding.EncodeToString(sig) + "\n"
	return os.WriteFile(path, []byte(line), 0o600)
}

func signBundle(b *bundle, vendorPrivPEMPath string) ([]byte, error) {
	raw, err := os.ReadFile(vendorPrivPEMPath)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("vendor private key: no PEM block")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("private key is not ed25519")
	}
	payload, err := b.canonicalBytes()
	if err != nil {
		return nil, err
	}
	return ed25519.Sign(priv, payload), nil
}

func validateBundleFields(b *bundle) error {
	const maxWindow = 72 * time.Hour
	if b.Version != bundleVersion {
		return errors.New("bad bundle version")
	}
	if strings.TrimSpace(b.ApplianceID) == "" || strings.TrimSpace(b.CaseID) == "" || strings.TrimSpace(b.Nonce) == "" {
		return errors.New("missing field")
	}
	if err := validateSupportPubkey(b.SupportPubkey); err != nil {
		return fmt.Errorf("support_pubkey: %w", err)
	}
	nb, err := time.Parse(time.RFC3339, b.NotBefore)
	if err != nil {
		return errors.New("not_before")
	}
	na, err := time.Parse(time.RFC3339, b.NotAfter)
	if err != nil {
		return errors.New("not_after")
	}
	if na.Sub(nb) > maxWindow {
		return errors.New("window longer than 72h")
	}
	if _, err := time.Parse(time.RFC3339, b.IssuedAt); err != nil {
		return errors.New("issued_at")
	}
	return nil
}

func issueBundle(b *bundle, keyFile, outJSON string) error {
	if err := validateBundleFields(b); err != nil {
		return fmt.Errorf("bundle validation: %w", err)
	}
	sig, err := signBundle(b, keyFile)
	if err != nil {
		return fmt.Errorf("sign: %w", err)
	}
	payload, err := b.canonicalBytes()
	if err != nil {
		return err
	}
	if err := os.WriteFile(outJSON, payload, 0o600); err != nil {
		return err
	}
	return writeDetachedSignature(sigPathForBundle(outJSON), sig)
}