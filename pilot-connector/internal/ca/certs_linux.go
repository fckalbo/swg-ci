//go:build linux

package ca

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ourCAPrefix names the agent's own trust files and NSS nicknames: "amastan-ca-" and the first 16
// hex digits of the certificate's SHA-256. Each CA (appliance, next, interception, next
// interception) has its own file and nickname, keyed by the certificate like the Windows Root
// store (by thumbprint): installing one CA never overwrites or removes another. The name only
// finds a file; what is removed is decided by the full SHA-256 the trust manifest recorded.
const ourCAPrefix = "amastan-ca-"

func sha256Hex(der []byte) string {
	s := sha256.Sum256(der)
	return hex.EncodeToString(s[:])
}

func sha1Hex(der []byte) string {
	s := sha1.Sum(der) // the Windows thumbprint Uninstall names a CA by; never a security check
	return hex.EncodeToString(s[:])
}

func caFileName(sum string) string { return ourCAPrefix + sum[:16] + ".crt" }

// nssNickname is the agent's NSS nickname for the CA with this SHA-256.
func nssNickname(sum string) string { return ourCAPrefix + sum[:16] }

func certPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// readCertFile reads one certificate (PEM or DER) from path.
func readCertFile(path string) (*x509.Certificate, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	der := raw
	if block, _ := pem.Decode(raw); block != nil {
		der = block.Bytes
	}
	return x509.ParseCertificate(der)
}

// certsIn parses every certificate in a PEM file (a bundle or an anchor file); one DER file gives one.
func certsIn(raw []byte) []*x509.Certificate {
	var out []*x509.Certificate
	rest := raw
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(block.Bytes); err == nil {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		if c, err := x509.ParseCertificate(raw); err == nil {
			out = append(out, c)
		}
	}
	return out
}

// fileHoldsDER reports whether the file at path (on this host) holds exactly this certificate.
func fileHoldsDER(path string, der []byte) bool {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false
	}
	for _, c := range certsIn(raw) {
		if bytes.Equal(c.Raw, der) {
			return true
		}
	}
	return false
}

// looksLikeAppliance: subject or issuer CN is an appliance CA name (the Windows uninstaller's
// look-alike rule, W6-F). Used only to list what the agent did not add; it never removes.
func looksLikeAppliance(c *x509.Certificate) bool {
	return NameLooksLikeApplianceCA(c.Subject.CommonName) || NameLooksLikeApplianceCA(c.Issuer.CommonName)
}

// writeFileAtomic writes data to path (on this host) through a temp file in the same folder and a
// rename: a reader never sees half a file, and a symlink planted at path is replaced, not followed.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".amastan-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	done := false
	defer func() {
		if !done {
			_ = os.Remove(name)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := syncFile(tmp); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	done = true
	if err := syncDir(dir); err != nil {
		return fmt.Errorf("sync the folder of %s: %w", path, err)
	}
	return nil
}

// syncFile and syncDir make a trust write durable (L3 T1): the content reaches the disk before the
// rename replaces the old file, and the rename after it. Tests replace them.
var (
	syncFile = func(f *os.File) error { return f.Sync() }
	syncDir  = func(dir string) error {
		d, err := os.Open(dir)
		if err != nil {
			return err
		}
		defer d.Close()
		return d.Sync()
	}
)

// writeCertIfDifferent writes the CA (PEM) to path unless path already holds exactly it. It
// reports whether it wrote.
func writeCertIfDifferent(path string, der []byte) (bool, error) {
	if raw, err := os.ReadFile(path); err == nil && bytes.Equal(raw, certPEM(der)) {
		return false, nil
	}
	if err := writeFileAtomic(path, certPEM(der), 0o644); err != nil {
		return false, err
	}
	return true, nil
}

// removeOurFile deletes path (real path, on this host) only while it still holds exactly the CA
// with this SHA-256. It says what it did in the uninstaller's words.
func removeOurFile(real, sum string, res *TrustPurgeResult) bool {
	path := sysPath(real)
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return false
	}
	if err != nil {
		res.Failed = append(res.Failed, fmt.Sprintf("%s: %v", real, err))
		return false
	}
	certs := certsIn(raw)
	if len(certs) != 1 || sha256Hex(certs[0].Raw) != sum {
		res.Left = append(res.Left, fmt.Sprintf("%s: no longer holds the agent's CA %s (changed by someone else), left in place", real, short(sum)))
		return false
	}
	if err := os.Remove(path); err != nil {
		res.Failed = append(res.Failed, fmt.Sprintf("%s: %v", real, err))
		return false
	}
	res.Removed = append(res.Removed, fmt.Sprintf("%s (CA %s)", real, short(sum)))
	return true
}

func short(sum string) string {
	if len(sum) > 16 {
		return sum[:16]
	}
	return sum
}

func subjectOf(c *x509.Certificate) string {
	if cn := strings.TrimSpace(c.Subject.CommonName); cn != "" {
		return cn
	}
	return c.Subject.String()
}
