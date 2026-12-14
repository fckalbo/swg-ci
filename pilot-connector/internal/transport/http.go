package transport

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// TrimBase normalizes the appliance base URL.
func TrimBase(baseURL string) string {
	return strings.TrimRight(strings.TrimSpace(baseURL), "/")
}

// PinnedCA reports the appliance pin (F-002). pinned is true when the agent has or had a pin;
// sha256Hex is the SHA-256 (lowercase hex of the DER) of the pinned CA, empty when the pin is lost
// (gone, unreadable, replaced). App sets it at startup, like AppliancePinned.
var PinnedCA func() (sha256Hex string, pinned bool)

// Anchor is what a control-plane client verifies the server certificate against.
type Anchor int

const (
	// AnchorNone: nothing that authenticates the appliance (system roots, skip-verify, a lost
	// pin, or a pinned CA missing from the CA file). Unsigned sections are never taken from it.
	AnchorNone Anchor = iota
	// AnchorCAFile: the recorded CA file of an agent that was never pinned (the trust it had
	// before r1.1.0).
	AnchorCAFile
	// AnchorPin: the pinned appliance CA and nothing else.
	AnchorPin
)

// NewHTTPClient builds an HTTPS client with optional CA pinning.
func NewHTTPClient(caCertPath string, timeout time.Duration) (*http.Client, error) {
	client, _, err := NewControlPlaneHTTPClient(caCertPath, timeout)
	return client, err
}

// NewControlPlaneHTTPClient is NewHTTPClient that also reports what TLS is anchored in.
//   - Pinned agent: the pinned CA and nothing else. The file at caCertPath only says where to read
//     it; a certificate there that is not the pinned CA is left out, and with none left (or no file)
//     every handshake fails. Never the system roots, never skip-verify.
//   - Pin lost: the CA file, so the agent can still report that it refuses everything, but
//     AnchorNone. Never the system roots (no file: nothing is trusted), never skip-verify.
//   - Never pinned: as before r1.1.0 (skip-verify, the CA file, or the system roots); only the CA
//     file without skip-verify is AnchorCAFile.
func NewControlPlaneHTTPClient(caCertPath string, timeout time.Duration) (client *http.Client, anchor Anchor, err error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}

	want, pinned := pinState()
	switch {
	case pinned && want != "":
		pool, found, err := pinnedCAPool(caCertPath, want)
		if err != nil {
			return nil, AnchorNone, err
		}
		// During a CA rotation the next CA is trusted too (W2-PF15): the pinned CA until the box
		// re-issues :8443, the next CA from then on.
		nextSum := ""
		if next := nextCA(); next != nil {
			pool.AddCert(next)
			sum := sha256.Sum256(next.Raw)
			nextSum = hex.EncodeToString(sum[:])
			found = true
		}
		transport.TLSClientConfig.RootCAs = pool
		if found {
			anchor = AnchorPin
		}
		if nextSum != "" {
			seen := &atomic.Bool{}
			transport.TLSClientConfig.VerifyConnection = func(cs tls.ConnectionState) error {
				// Called after Go verified the chain against the roots above.
				for _, chain := range cs.VerifiedChains {
					if n := len(chain); n > 0 {
						if sum := sha256.Sum256(chain[n-1].Raw); hex.EncodeToString(sum[:]) == nextSum {
							seen.Store(true)
						}
					}
				}
				return nil
			}
			defer func() {
				if client != nil {
					nextVerified.Store(client, nextVerification{sum: nextSum, seen: seen})
				}
			}()
		}
	case pinned:
		pool := x509.NewCertPool()
		if caCertPath != "" {
			if pool, err = loadCAPool(caCertPath); err != nil {
				return nil, AnchorNone, err
			}
		}
		transport.TLSClientConfig.RootCAs = pool
		log.Printf("swg-agent appliance pin lost: every order from the appliance is refused (re-enrol from a new bundle)")
	case InsecureSkipVerifyRequested():
		transport.TLSClientConfig.InsecureSkipVerify = true
	case caCertPath != "":
		pool, err := loadCAPool(caCertPath)
		if err != nil {
			return nil, AnchorNone, err
		}
		transport.TLSClientConfig.RootCAs = pool
		anchor = AnchorCAFile
	}

	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &http.Client{Timeout: timeout, Transport: transport}, anchor, nil
}

// NextCA returns the next CA of a pin during a rotation (PEM), nil when none (W2-PF15). App sets
// it at startup, like PinnedCA. Only a pin that loads has one.
var NextCA func() []byte

func nextCA() *x509.Certificate {
	if NextCA == nil {
		return nil
	}
	raw := NextCA()
	if len(raw) == 0 {
		return nil
	}
	block, _ := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil
	}
	return cert
}

type nextVerification struct {
	sum  string
	seen *atomic.Bool
}

// nextVerified maps a control-plane *http.Client to whether one of its TLS handshakes verified a
// leaf that chains to the next CA.
var nextVerified sync.Map

// ConfiguredNextCA is the SHA-256 of the next CA c was built to trust (W2-PF15 dual trust), or
// empty when it trusts none. Used to keep the live client aligned with the pin after a migrate
// revert restores a client built under a different next-CA state.
func ConfiguredNextCA(c *http.Client) string {
	if c == nil {
		return ""
	}
	v, ok := nextVerified.Load(c)
	if !ok {
		return ""
	}
	return v.(nextVerification).sum
}

// VerifiedNextCA returns the SHA-256 of the next CA when one of c's TLS handshakes verified a
// server certificate chaining to it, empty otherwise.
func VerifiedNextCA(c *http.Client) string {
	v, ok := nextVerified.Load(c)
	if !ok {
		return ""
	}
	nv := v.(nextVerification)
	if !nv.seen.Load() {
		return ""
	}
	return nv.sum
}

// ForgetClient drops what is recorded for c (a client that is replaced).
func ForgetClient(c *http.Client) {
	nextVerified.Delete(c)
}

func pinState() (string, bool) {
	if PinnedCA == nil {
		return "", false
	}
	return PinnedCA()
}

// pinnedCAPool holds the certificates of path whose SHA-256 is want. found is false when there
// is none: the pool is then empty, not nil, so it trusts nothing.
func pinnedCAPool(path, want string) (pool *x509.CertPool, found bool, err error) {
	pool = x509.NewCertPool()
	if path == "" {
		return pool, false, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, false, fmt.Errorf("read CA cert %s: %w", path, err)
	}
	for {
		var block *pem.Block
		block, raw = pem.Decode(raw)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		sum := sha256.Sum256(cert.Raw)
		if hex.EncodeToString(sum[:]) == want {
			pool.AddCert(cert)
			found = true
		}
	}
	if !found {
		log.Printf("swg-agent CA file %s does not hold the pinned appliance CA (sha256 %s): HTTPS to the control plane is refused", path, want)
	}
	return pool, found, nil
}

func loadCAPool(path string) (*x509.CertPool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read CA cert %s: %w", path, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, fmt.Errorf("invalid CA cert PEM: %s", path)
	}
	return pool, nil
}
