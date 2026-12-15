//go:build windows

package ca

import (
	"crypto/sha1"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/hiddenexec"
)

func verifyTrusted(caPath string) (bool, string) {
	if caPath != "" {
		if thumb, err := fileThumbprint(caPath); err == nil {
			for _, args := range [][]string{{"-store", "-user", "Root"}, {"-store", "Root"}} {
				out, err := hiddenexec.Command("certutil", args...).CombinedOutput()
				if err != nil {
					continue
				}
				if strings.Contains(strings.ToUpper(string(out)), thumb) {
					if len(args) == 3 {
						return true, "user Root store"
					}
					return true, "machine Root store"
				}
			}
		}
	}
	for _, args := range [][]string{{"-store", "-user", "Root"}, {"-store", "Root"}} {
		out, err := hiddenexec.Command("certutil", args...).CombinedOutput()
		if err != nil {
			continue
		}
		upper := string(out)
		// W4-CA: Amastan Appliance CA / Interception + legacy Pilot / AI-SWG nicknames.
		if NameLooksLikeApplianceCA(upper) {
			if len(args) == 3 {
				return true, "user Root store (name)"
			}
			return true, "machine Root store (name)"
		}
	}
	return false, "not found — run: pilot-connect install-ca --ca <path>"
}

func fileThumbprint(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	der := raw
	if block, _ := pem.Decode(raw); block != nil {
		der = block.Bytes
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return "", err
	}
	sum := sha1.Sum(cert.Raw)
	return strings.ToUpper(hex.EncodeToString(sum[:])), nil
}
