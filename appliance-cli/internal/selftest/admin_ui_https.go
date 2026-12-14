package selftest

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// adminUICertSourceMarker is the file the certificate manager writes next to the
// Admin UI leaf (scripts/runtime/certmgmt/admin_ui.py CERT_SOURCE_MARKER).
const adminUICertSourceMarker = ".admin-ui-cert-source"

// errAdminUICertUnexpected is returned when TLS verification fails because the
// served leaf is not what the appliance expects (wrong pin or wrong CA).
var errAdminUICertUnexpected = errors.New("Admin UI certificate is not the one the appliance expects")

// readAdminUICertSource mirrors certmgmt.admin_ui._read_cert_source for the two
// known markers, but fails closed on an unreadable or unknown marker file.
// No marker file means appliance-issued (ca-issued), matching the manager.
func readAdminUICertSource(certPath string) (string, error) {
	if strings.TrimSpace(certPath) == "" {
		return "", fmt.Errorf("Admin UI certificate path is not configured")
	}
	marker := filepath.Join(filepath.Dir(certPath), adminUICertSourceMarker)
	raw, err := os.ReadFile(marker)
	if err != nil {
		if os.IsNotExist(err) {
			return "ca-issued", nil
		}
		return "", fmt.Errorf("Admin UI certificate source marker unreadable: %w", err)
	}
	value := strings.ToLower(strings.TrimSpace(string(raw)))
	switch value {
	case "imported", "ca-issued":
		return value, nil
	case "":
		return "", fmt.Errorf("Admin UI certificate source marker is empty")
	default:
		return "", fmt.Errorf("Admin UI certificate source marker is unknown (%q)", value)
	}
}

func loadPinnedAdminUILeaf(certPath string) (*x509.Certificate, []byte, error) {
	pemBytes, err := os.ReadFile(certPath)
	if err != nil {
		return nil, nil, fmt.Errorf("imported Admin UI certificate unreadable: %w", err)
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, nil, fmt.Errorf("imported Admin UI certificate file contains no certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("imported Admin UI certificate unreadable: %w", err)
	}
	now := time.Now()
	if now.Before(cert.NotBefore) || now.After(cert.NotAfter) {
		return nil, nil, fmt.Errorf("imported Admin UI certificate is not currently valid")
	}
	return cert, append([]byte(nil), block.Bytes...), nil
}

func tlsConfigForImportedAdminUI(certPath string) (*tls.Config, error) {
	_, wantDER, err := loadPinnedAdminUILeaf(certPath)
	if err != nil {
		return nil, err
	}
	// Hostname and chain are the customer's; we still verify by pinning the
	// served leaf DER to the imported file and checking validity now.
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, //nolint:gosec // VerifyPeerCertificate pins DER + validity
		VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return errAdminUICertUnexpected
			}
			if !bytes.Equal(rawCerts[0], wantDER) {
				return errAdminUICertUnexpected
			}
			served, parseErr := x509.ParseCertificate(rawCerts[0])
			if parseErr != nil {
				return errAdminUICertUnexpected
			}
			now := time.Now()
			if now.Before(served.NotBefore) || now.After(served.NotAfter) {
				return errAdminUICertUnexpected
			}
			return nil
		},
	}, nil
}

func tlsConfigForCAIssuedAdminUI(caPath string) (*tls.Config, error) {
	caPEM, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("Pilot CA unavailable for HTTPS Admin UI probe: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("Pilot CA file contains no usable certificate")
	}
	return &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}, nil
}

func isAdminUICertVerifyFailure(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errAdminUICertUnexpected) {
		return true
	}
	var (
		unknownAuthority x509.UnknownAuthorityError
		hostnameErr      x509.HostnameError
		certInvalid      x509.CertificateInvalidError
		sysRoots         x509.SystemRootsError
	)
	if errors.As(err, &unknownAuthority) || errors.As(err, &hostnameErr) ||
		errors.As(err, &certInvalid) || errors.As(err, &sysRoots) {
		return true
	}
	var verifyErr *tls.CertificateVerificationError
	if errors.As(err, &verifyErr) {
		return true
	}
	// No string fallback: phrases like "tls: first record does not look like a
	// TLS handshake" are connection/handshake failures (wrong process, plain
	// HTTP, mid-restart), not certificate verification. Typed errors.Is /
	// errors.As above already cover pin mismatches and x509/tls verify wraps.
	return false
}
