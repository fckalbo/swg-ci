package tlsbump

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
)

// CA is the signing authority used to mint leaves.
type CA struct {
	Cert   *x509.Certificate
	Signer crypto.Signer
	// KeyID is the CA SubjectKeyId, or (when the CA certificate carries none,
	// as certmgmt/crypto.py generates it) the RFC 5280 method-1 key id of its
	// public key. Used as the leaf AuthorityKeyId.
	KeyID []byte
}

// LoadCAFiles reads a PEM CA certificate and its PEM private key.
func LoadCAFiles(certPath, keyPath string) (*CA, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("read CA certificate: %w", err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read CA key: %w", err)
	}
	ca, err := ParseCA(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("CA %s / %s: %w", certPath, keyPath, err)
	}
	return ca, nil
}

// ParseCA parses a CA certificate and key. The key may be PKCS#1 RSA, PKCS#8
// (RSA, ECDSA or Ed25519) or SEC1 EC, unencrypted.
func ParseCA(certPEM, keyPEM []byte) (*CA, error) {
	var cert *x509.Certificate
	for rest := certPEM; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type == "CERTIFICATE" {
			c, err := x509.ParseCertificate(b.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parse CA certificate: %w", err)
			}
			cert = c
			break
		}
	}
	if cert == nil {
		return nil, errors.New("no CERTIFICATE block in CA certificate file")
	}
	if !cert.BasicConstraintsValid || !cert.IsCA {
		return nil, errors.New("CA certificate is not a CA (basicConstraints CA:TRUE missing)")
	}
	if cert.KeyUsage != 0 && cert.KeyUsage&x509.KeyUsageCertSign == 0 {
		return nil, errors.New("CA certificate keyUsage lacks keyCertSign")
	}
	signer, err := parsePrivateKey(keyPEM)
	if err != nil {
		return nil, err
	}
	pub, ok := signer.Public().(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !pub.Equal(cert.PublicKey) {
		return nil, errors.New("CA key does not match CA certificate")
	}
	keyID := cert.SubjectKeyId
	if len(keyID) == 0 {
		keyID, err = publicKeyID(cert)
		if err != nil {
			return nil, err
		}
	}
	return &CA{Cert: cert, Signer: signer, KeyID: keyID}, nil
}

func parsePrivateKey(keyPEM []byte) (crypto.Signer, error) {
	for rest := keyPEM; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return nil, errors.New("no private key PEM block in CA key file")
		}
		if _, enc := b.Headers["Proc-Type"]; enc || b.Type == "ENCRYPTED PRIVATE KEY" {
			return nil, errors.New("encrypted CA key is not supported")
		}
		var (
			k   any
			err error
		)
		switch b.Type {
		case "RSA PRIVATE KEY":
			k, err = x509.ParsePKCS1PrivateKey(b.Bytes)
		case "EC PRIVATE KEY":
			k, err = x509.ParseECPrivateKey(b.Bytes)
		case "PRIVATE KEY":
			k, err = x509.ParsePKCS8PrivateKey(b.Bytes)
		default:
			continue // e.g. "EC PARAMETERS"
		}
		if err != nil {
			return nil, fmt.Errorf("parse CA key (%s): %w", b.Type, err)
		}
		switch s := k.(type) {
		case *rsa.PrivateKey:
			return s, nil
		case *ecdsa.PrivateKey:
			return s, nil
		case ed25519.PrivateKey:
			return s, nil
		default:
			return nil, fmt.Errorf("unsupported CA key type %T", k)
		}
	}
}

// publicKeyID is the SHA-1 of the subjectPublicKey BIT STRING (RFC 5280
// section 4.2.1.2, method 1).
func publicKeyID(cert *x509.Certificate) ([]byte, error) {
	var spki struct {
		Algorithm asn1.RawValue
		PublicKey asn1.BitString
	}
	if _, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &spki); err != nil {
		return nil, fmt.Errorf("parse CA public key info: %w", err)
	}
	sum := sha1.Sum(spki.PublicKey.Bytes)
	return sum[:], nil
}
