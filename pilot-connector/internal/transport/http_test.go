package transport

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
)

func tlsInsecureSkip(c *http.Client) bool {
	if c == nil || c.Transport == nil {
		return false
	}
	tr, ok := c.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil {
		return false
	}
	return tr.TLSClientConfig.InsecureSkipVerify
}

func TestNewHTTPClientInsecureSkipWhenUnpinned(t *testing.T) {
	t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "1")
	AppliancePinned = func() bool { return false }
	t.Cleanup(func() { AppliancePinned = nil; t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "") })
	c, err := NewHTTPClient("", 0)
	if err != nil {
		t.Fatal(err)
	}
	if !tlsInsecureSkip(c) {
		t.Fatal("expected InsecureSkipVerify when unpinned in lab")
	}
}

func TestNewHTTPClientIgnoresInsecureSkipWhenPinned(t *testing.T) {
	t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "1")
	AppliancePinned = func() bool { return true }
	t.Cleanup(func() { AppliancePinned = nil; t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "") })
	c, err := NewHTTPClient("", 0)
	if err != nil {
		t.Fatal(err)
	}
	if tlsInsecureSkip(c) {
		t.Fatal("pinned agent must not skip TLS verification")
	}
}

func rootCAs(t *testing.T, c *http.Client) *x509.CertPool {
	t.Helper()
	return c.Transport.(*http.Transport).TLSClientConfig.RootCAs
}

func setPinnedCA(t *testing.T, caPEM []byte) {
	t.Helper()
	block, _ := pem.Decode(caPEM)
	sum := sha256.Sum256(block.Bytes)
	PinnedCA = func() (string, bool) { return hex.EncodeToString(sum[:]), true }
	AppliancePinned = func() bool { return true }
	t.Cleanup(func() { PinnedCA, AppliancePinned = nil, nil })
}

// F-002: a pinned agent's TLS roots are the pinned CA only, whatever else the CA file holds.
func TestPinnedClientTrustsOnlyThePinnedCA(t *testing.T) {
	pinned, other := pintest.NewCA(t, "Pinned CA"), pintest.NewCA(t, "Other CA")
	setPinnedCA(t, pinned.PEM)
	path := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(path, append(append([]byte{}, other.PEM...), pinned.PEM...), 0o644); err != nil {
		t.Fatal(err)
	}
	c, anchor, err := NewControlPlaneHTTPClient(path, 0)
	if err != nil || anchor != AnchorPin {
		t.Fatalf("anchor=%v err=%v", anchor, err)
	}
	want := x509.NewCertPool()
	want.AddCert(pinned.Cert)
	if !rootCAs(t, c).Equal(want) {
		t.Fatal("the TLS roots are not exactly the pinned CA")
	}
}

// A CA file that does not hold the pinned CA, or no CA file at all, leaves an empty root pool:
// every handshake fails. Never nil (the system roots), never the file's other certificates.
func TestPinnedClientWithoutThePinnedCATrustsNothing(t *testing.T) {
	pinned, other := pintest.NewCA(t, "Pinned CA"), pintest.NewCA(t, "Replacement CA")
	setPinnedCA(t, pinned.PEM)
	replaced := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(replaced, other.PEM, 0o644); err != nil {
		t.Fatal(err)
	}
	for name, path := range map[string]string{"replaced CA file": replaced, "no CA file": ""} {
		c, anchor, err := NewControlPlaneHTTPClient(path, 0)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		pool := rootCAs(t, c)
		if anchor != AnchorNone || pool == nil || !pool.Equal(x509.NewCertPool()) {
			t.Fatalf("%s: anchor=%v, want an empty root pool", name, anchor)
		}
	}
}

// The lab switch changes nothing for a pinned agent: verification stays on, roots stay the pin.
func TestPinnedClientIgnoresInsecureSkip(t *testing.T) {
	pinned := pintest.NewCA(t, "Pinned CA")
	setPinnedCA(t, pinned.PEM)
	t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "1")
	path := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(path, pinned.PEM, 0o644); err != nil {
		t.Fatal(err)
	}
	c, anchor, err := NewControlPlaneHTTPClient(path, 0)
	if err != nil || anchor != AnchorPin || tlsInsecureSkip(c) {
		t.Fatalf("anchor=%v skip=%v err=%v", anchor, tlsInsecureSkip(c), err)
	}
}

// An agent that was never pinned: AnchorCAFile only for its CA file without skip-verify; the
// system roots and skip-verify are AnchorNone (round 2 ruling).
func TestUnpinnedClientAnchors(t *testing.T) {
	ca := pintest.NewCA(t, "Some CA")
	path := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(path, ca.PEM, 0o644); err != nil {
		t.Fatal(err)
	}
	c, anchor, err := NewControlPlaneHTTPClient(path, 0)
	if err != nil || anchor != AnchorCAFile {
		t.Fatalf("CA file: anchor=%v err=%v", anchor, err)
	}
	want := x509.NewCertPool()
	want.AddCert(ca.Cert)
	if !rootCAs(t, c).Equal(want) || tlsInsecureSkip(c) {
		t.Fatal("CA file: roots are not the CA file")
	}
	if c, anchor, err := NewControlPlaneHTTPClient("", 0); err != nil || anchor != AnchorNone || rootCAs(t, c) != nil {
		t.Fatalf("no CA file: anchor=%v err=%v, want the system roots and AnchorNone", anchor, err)
	}
	if _, _, err := NewControlPlaneHTTPClient(filepath.Join(t.TempDir(), "missing.crt"), 0); err == nil {
		t.Fatal("a missing CA file must be an error, not the system roots")
	}
	t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "1")
	for _, p := range []string{path, ""} {
		c, anchor, err := NewControlPlaneHTTPClient(p, 0)
		if err != nil || anchor != AnchorNone || !tlsInsecureSkip(c) {
			t.Fatalf("skip-verify (CA file %q): anchor=%v skip=%v err=%v", p, anchor, tlsInsecureSkip(c), err)
		}
	}
}

// A pin that is lost: the CA file only (so the agent can report), AnchorNone, skip-verify ignored,
// and without a CA file nothing at all, never the system roots.
func TestLostPinClient(t *testing.T) {
	ca := pintest.NewCA(t, "Recorded CA")
	PinnedCA = func() (string, bool) { return "", true }
	AppliancePinned = func() bool { return true }
	t.Cleanup(func() { PinnedCA, AppliancePinned = nil, nil })
	t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "1")
	path := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(path, ca.PEM, 0o644); err != nil {
		t.Fatal(err)
	}
	c, anchor, err := NewControlPlaneHTTPClient(path, 0)
	want := x509.NewCertPool()
	want.AddCert(ca.Cert)
	if err != nil || anchor != AnchorNone || tlsInsecureSkip(c) || !rootCAs(t, c).Equal(want) {
		t.Fatalf("lost pin with a CA file: anchor=%v skip=%v err=%v", anchor, tlsInsecureSkip(c), err)
	}
	c, anchor, err = NewControlPlaneHTTPClient("", 0)
	pool := rootCAs(t, c)
	if err != nil || anchor != AnchorNone || tlsInsecureSkip(c) || pool == nil || !pool.Equal(x509.NewCertPool()) {
		t.Fatalf("lost pin without a CA file: anchor=%v err=%v, want an empty root pool", anchor, err)
	}
}

// W2-PF15: during a rotation the roots are {pinned, next} and nothing else; a handshake that
// verifies a leaf of the next CA is recorded on that client only.
func TestPinnedClientTrustsTheNextCA(t *testing.T) {
	pinned, next, other := pintest.NewCA(t, "Pinned CA"), pintest.NewCA(t, "Next CA"), pintest.NewCA(t, "Other CA")
	setPinnedCA(t, pinned.PEM)
	NextCA = func() []byte { return next.PEM }
	t.Cleanup(func() { NextCA = nil })
	path := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(path, append(append([]byte{}, other.PEM...), pinned.PEM...), 0o644); err != nil {
		t.Fatal(err)
	}
	c, anchor, err := NewControlPlaneHTTPClient(path, 0)
	if err != nil || anchor != AnchorPin {
		t.Fatalf("anchor=%v err=%v", anchor, err)
	}
	want := x509.NewCertPool()
	want.AddCert(pinned.Cert)
	want.AddCert(next.Cert)
	if !rootCAs(t, c).Equal(want) {
		t.Fatal("roots are not exactly {pinned, next}")
	}

	for _, tc := range []struct {
		name   string
		issuer pintest.CA
		ok     bool
		seen   bool
	}{
		{"pinned CA leaf", pinned, true, false},
		{"other CA leaf", other, false, false},
		{"next CA leaf", next, true, true},
	} {
		c, _, err := NewControlPlaneHTTPClient(path, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		leaf := tc.issuer.ServerCert(t)
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}}
		srv.StartTLS()
		resp, err := c.Get(srv.URL)
		if err == nil {
			resp.Body.Close()
		}
		srv.Close()
		if (err == nil) != tc.ok {
			t.Fatalf("%s: err=%v", tc.name, err)
		}
		sum := sha256.Sum256(next.Cert.Raw)
		if got := VerifiedNextCA(c); (got == hex.EncodeToString(sum[:])) != tc.seen || (!tc.seen && got != "") {
			t.Fatalf("%s: VerifiedNextCA=%q", tc.name, got)
		}
		ForgetClient(c)
		if VerifiedNextCA(c) != "" {
			t.Fatalf("%s: not forgotten", tc.name)
		}
	}
}

// A lost pin or an agent that was never pinned gets no next CA in its roots.
func TestNoNextCAWithoutAPin(t *testing.T) {
	next := pintest.NewCA(t, "Next CA")
	NextCA = func() []byte { return next.PEM }
	t.Cleanup(func() { NextCA, PinnedCA, AppliancePinned = nil, nil, nil })
	ca := pintest.NewCA(t, "Recorded CA")
	path := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(path, ca.PEM, 0o644); err != nil {
		t.Fatal(err)
	}
	only := x509.NewCertPool()
	only.AddCert(ca.Cert)
	for name, state := range map[string]func() (string, bool){
		"never pinned": func() (string, bool) { return "", false },
		"pin lost":     func() (string, bool) { return "", true },
	} {
		PinnedCA = state
		c, _, err := NewControlPlaneHTTPClient(path, 0)
		if err != nil || !rootCAs(t, c).Equal(only) {
			t.Fatalf("%s: roots are not the CA file only (%v)", name, err)
		}
	}
}
