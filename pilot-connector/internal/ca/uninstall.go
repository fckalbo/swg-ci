package ca

import (
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
)

// Uninstall removes one CA, given as PEM, from the trust stores Install puts CAs in (Windows: the
// machine and the user Root store, by SHA-1 thumbprint). Only for a CA the agent itself installed
// (W2-PF15): never the bundle CA, which the installer put there. No-op outside Windows.
func Uninstall(caPEM []byte) error {
	block, _ := pem.Decode(caPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return fmt.Errorf("no PEM certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return err
	}
	sum := sha1.Sum(cert.Raw) // the Windows thumbprint, not a security check
	return uninstallThumbprint(hex.EncodeToString(sum[:]))
}
