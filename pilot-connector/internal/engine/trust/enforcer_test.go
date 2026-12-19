package trust

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// trustFixture: a recorded bundle CA path, a pinned bundle, and an installer that only records.
type trustFixture struct {
	dir       string
	bundleCA  string
	bundle    pintest.Bundle
	installed []string
	e         *Enforcer
}

func newTrustFixture(t *testing.T) *trustFixture {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("PILOT_STATE_DIR", dir)
	t.Setenv("HOME", t.TempDir()) // never the developer's trust store
	t.Setenv("PILOT_CA_CERT", "")
	f := &trustFixture{dir: dir, bundle: pintest.New(t, "")}
	f.bundleCA = filepath.Join(dir, "bundle-ca.crt")
	if err := os.WriteFile(f.bundleCA, f.bundle.CAPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := state.SaveCACertPath(f.bundleCA); err != nil {
		t.Fatal(err)
	}
	f.e = &Enforcer{
		Pin: func() (pin.Pin, error) { return f.bundle.Pin, nil },
		Install: func(path string, system bool) error {
			f.installed = append(f.installed, path)
			return nil
		},
	}
	return f
}

// assertRefusedUntouched: refused with code, nothing written, CA path unchanged, and the trust
// store only got the recorded bundle CA again (drift repair), never the refused one.
func (f *trustFixture) assertRefusedUntouched(t *testing.T, err error, code string) {
	t.Helper()
	var r *pin.Refusal
	if !errors.As(err, &r) || r.Code != code {
		t.Fatalf("want refusal %q, got %v", code, err)
	}
	if _, statErr := os.Stat(filepath.Join(f.dir, "appliance-ca.crt")); !os.IsNotExist(statErr) {
		t.Fatalf("refused CA was written to disk (stat err=%v)", statErr)
	}
	st, _ := state.Load()
	if st.CACertPath != f.bundleCA {
		t.Fatalf("ca_cert_path moved to %q", st.CACertPath)
	}
	if len(f.installed) != 1 || f.installed[0] != f.bundleCA {
		t.Fatalf("want only the recorded bundle CA re-installed, got %v", f.installed)
	}
}

func TestApplyRefusesUnsignedNetworkCA(t *testing.T) {
	f := newTrustFixture(t)
	attacker := pintest.CAPEM(t, "Attacker CA")
	err := f.e.Apply(context.Background(), domain.TrustPolicy{CACertPEM: string(attacker)})
	f.assertRefusedUntouched(t, err, "ca:unsigned")
}

func TestApplyRefusesCASignedByAnotherKey(t *testing.T) {
	f := newTrustFixture(t)
	other := pintest.New(t, "")
	forged := pintest.SignTrust(other.Key, domain.TrustPolicy{CACertPEM: string(pintest.CAPEM(t, "Attacker CA"))})
	err := f.e.Apply(context.Background(), forged)
	f.assertRefusedUntouched(t, err, "ca:bad_signature")
}

func TestApplyRefusesNetworkCAWithoutPin(t *testing.T) {
	f := newTrustFixture(t)
	f.e.Pin = func() (pin.Pin, error) { return pin.Pin{}, errors.New("no appliance pin") }
	signed := pintest.SignTrust(f.bundle.Key, domain.TrustPolicy{CACertPEM: string(pintest.CAPEM(t, "Rotated CA"))})
	err := f.e.Apply(context.Background(), signed)
	f.assertRefusedUntouched(t, err, "ca:no_pin")
}

func TestApplyWithoutPEMReinstallsRecordedBundleCA(t *testing.T) {
	f := newTrustFixture(t)
	f.e.Pin = nil // nothing new from the network: no signature needed
	if err := f.e.Apply(context.Background(), domain.TrustPolicy{CAFingerprint: "AA"}); err != nil {
		t.Fatal(err)
	}
	if len(f.installed) != 1 || f.installed[0] != f.bundleCA {
		t.Fatalf("installed=%v want the recorded bundle CA", f.installed)
	}
}

// nextOrder is the box's order while a CA is staged: the pinned CA live (signed), next_ca signed
// with the next-CA kind (W2-PF11).
func (f *trustFixture) nextOrder(t *testing.T, next []byte) domain.TrustPolicy {
	t.Helper()
	live := pintest.SignTrust(f.bundle.Key, domain.TrustPolicy{CACertPEM: string(f.bundle.CAPEM)})
	n := pintest.SignTrustNext(f.bundle.Key, domain.NextCAPolicy{CACertPEM: string(next)})
	live.NextCA = &n
	return live
}

// W2-PF15: a next_ca the pinned key signed is staged: the pin is asked first, the CA is written to
// the next file and installed; the pinned CA file and ca_cert_path stay.
func TestApplyStagesASignedNextCA(t *testing.T) {
	f := newTrustFixture(t)
	var staged []string
	f.e.Stage = func(caPEM []byte) error { staged = append(staged, string(caPEM)); return nil }
	next := string(pintest.CAPEM(t, "Staged Appliance CA"))
	if err := f.e.Apply(context.Background(), f.nextOrder(t, []byte(next))); err != nil {
		t.Fatal(err)
	}
	if len(staged) != 1 || staged[0] != strings.TrimSpace(next) {
		t.Fatalf("staged=%q", staged)
	}
	raw, err := os.ReadFile(NextCAPath())
	if err != nil || string(raw) != strings.TrimSpace(next) {
		t.Fatalf("next CA not written: %v", err)
	}
	if !contains(f.installed, NextCAPath()) {
		t.Fatalf("installed=%v, want the next CA", f.installed)
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// No next CA from an unsigned next_ca, one signed by another key, or one signed with the
// trust-instead kind; each is refused with its code. A live order for another CA is refused
// (ca:not_pinned) and never staged.
func TestApplyStagesOnlyASignedNextCA(t *testing.T) {
	f := newTrustFixture(t)
	var staged []string
	f.e.Stage = func(caPEM []byte) error { staged = append(staged, string(caPEM)); return nil }
	next := pintest.CAPEM(t, "Staged Appliance CA")
	other := pintest.New(t, "")
	for code, mutate := range map[string]func(*domain.NextCAPolicy){
		"ca_next:unsigned":      func(n *domain.NextCAPolicy) { n.Signature = "" },
		"ca_next:bad_signature": func(n *domain.NextCAPolicy) { *n = pintest.SignTrustNext(other.Key, *n) },
	} {
		order := f.nextOrder(t, next)
		mutate(order.NextCA)
		err := f.e.Apply(context.Background(), order)
		var r *pin.Refusal
		if !errors.As(err, &r) || r.Code != code {
			t.Fatalf("want %s, got %v", code, err)
		}
	}
	crossKind := f.nextOrder(t, next)
	crossKind.NextCA.Signature = pintest.Sign(f.bundle.Key, pin.TrustMessage(crossKind.NextCA.CACertPEM, ""))
	if err := f.e.Apply(context.Background(), crossKind); err == nil {
		t.Fatal("a trust-instead signature was taken as a next CA")
	}
	instead := pintest.SignTrust(f.bundle.Key, domain.TrustPolicy{CACertPEM: string(next)})
	err := f.e.Apply(context.Background(), instead)
	var r *pin.Refusal
	if !errors.As(err, &r) || r.Code != "ca:not_pinned" {
		t.Fatalf("trust instead: want ca:not_pinned, got %v", err)
	}
	if len(staged) != 0 {
		t.Fatalf("staged %d CAs from refused orders", len(staged))
	}
	if _, err := os.Stat(NextCAPath()); !os.IsNotExist(err) {
		t.Fatal("a next CA file was written for a refused order")
	}
}

// Review P3: a staged next CA must be exactly one PEM certificate, a CA
// (BasicConstraintsValid && IsCA), and inside its validity window; otherwise refuse with a
// ca_next: code and stage nothing. Multi-certificate PEMs are refused (closes the multi-PEM P3).
func TestApplyRefusesInvalidNextCA(t *testing.T) {
	leaf := func(t *testing.T) []byte {
		t.Helper()
		ca := pintest.NewCA(t, "Issuer")
		c := ca.ServerCert(t)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]})
	}
	caAt := func(t *testing.T, notBefore, notAfter time.Time) []byte {
		t.Helper()
		priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tpl := &x509.Certificate{
			SerialNumber:          big.NewInt(time.Now().UnixNano()),
			Subject:               pkix.Name{CommonName: "Timed CA"},
			NotBefore:             notBefore,
			NotAfter:              notAfter,
			IsCA:                  true,
			BasicConstraintsValid: true,
			KeyUsage:              x509.KeyUsageCertSign,
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
		if err != nil {
			t.Fatal(err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	for _, tc := range []struct {
		code string
		pem  func(*testing.T) []byte
	}{
		{"ca_next:not_ca", leaf},
		{"ca_next:expired", func(t *testing.T) []byte {
			return caAt(t, time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))
		}},
		{"ca_next:not_yet_valid", func(t *testing.T) []byte {
			return caAt(t, time.Now().Add(time.Hour), time.Now().Add(48*time.Hour))
		}},
		{"ca_next:multi_cert", func(t *testing.T) []byte {
			a := pintest.CAPEM(t, "CA A")
			b := pintest.CAPEM(t, "CA B")
			return append(append([]byte{}, a...), b...)
		}},
	} {
		t.Run(tc.code, func(t *testing.T) {
			f := newTrustFixture(t)
			var staged int
			f.e.Stage = func([]byte) error { staged++; return nil }
			raw := tc.pem(t)
			err := f.e.Apply(context.Background(), f.nextOrder(t, raw))
			var r *pin.Refusal
			if !errors.As(err, &r) || r.Code != tc.code {
				t.Fatalf("want %s, got %v", tc.code, err)
			}
			if staged != 0 {
				t.Fatalf("staged despite %s", tc.code)
			}
			if _, err := os.Stat(NextCAPath()); !os.IsNotExist(err) {
				t.Fatalf("next CA file written for %s", tc.code)
			}
			if contains(f.installed, NextCAPath()) {
				t.Fatalf("installed next CA for %s: %v", tc.code, f.installed)
			}
		})
	}
}

// When the next CA cannot be recorded, it is not written or installed.
func TestApplyStopsWhenTheNextCACannotBeRecorded(t *testing.T) {
	f := newTrustFixture(t)
	f.e.Stage = func([]byte) error { return errors.New("state.json is read-only") }
	if err := f.e.Apply(context.Background(), f.nextOrder(t, pintest.CAPEM(t, "Staged CA"))); err == nil {
		t.Fatal("want the error")
	}
	if _, statErr := os.Stat(NextCAPath()); !os.IsNotExist(statErr) {
		t.Fatalf("the next CA was written although it was not recorded (stat err=%v)", statErr)
	}
	if contains(f.installed, NextCAPath()) {
		t.Fatalf("installed=%v", f.installed)
	}
}

// An agent that cannot stage refuses a rotation instead of swapping its trust.
func TestApplyWithoutStageRefusesARotation(t *testing.T) {
	f := newTrustFixture(t)
	err := f.e.Apply(context.Background(), f.nextOrder(t, pintest.CAPEM(t, "Staged CA")))
	var r *pin.Refusal
	if !errors.As(err, &r) || r.Code != "ca:no_stage" {
		t.Fatalf("want ca:no_stage, got %v", err)
	}
}

// After a v2 trust accept, abort must go through AcceptTrust (old_form + freshness), not
// VerifyTrust alone — otherwise a captured v1-only or lower-counter trust cancels a staged
// rotation (review P1).
func TestAbortRequiresAcceptTrustAfterV2(t *testing.T) {
	f := newTrustFixture(t)
	issued := "2026-12-18T12:00:00Z"
	v2 := pintest.SignTrust(f.bundle.Key, domain.TrustPolicy{
		CACertPEM: string(f.bundle.CAPEM),
		Counter:   10,
		IssuedAt:  issued,
	})
	if err := f.e.Apply(context.Background(), v2); err != nil {
		t.Fatal(err)
	}
	staged := pintest.CAPEM(t, "Staged CA")
	withNext, err := f.bundle.Pin.WithNextCA(staged)
	if err != nil {
		t.Fatal(err)
	}
	f.e.Pin = func() (pin.Pin, error) { return withNext, nil }
	drops := 0
	f.e.Unstage = func() error { drops++; return nil }
	f.e.Stage = func([]byte) error { t.Fatal("staged again"); return nil }

	v1 := pintest.SignTrust(f.bundle.Key, domain.TrustPolicy{CACertPEM: string(f.bundle.CAPEM)})
	_ = f.e.Apply(context.Background(), v1)
	if drops != 0 {
		t.Fatalf("v1-only trust aborted a staged rotation after v2 accept (drops=%d)", drops)
	}

	lower := pintest.SignTrust(f.bundle.Key, domain.TrustPolicy{
		CACertPEM: string(f.bundle.CAPEM),
		Counter:   5,
		IssuedAt:  issued,
	})
	_ = f.e.Apply(context.Background(), lower)
	if drops != 0 {
		t.Fatalf("lower-counter v2 aborted a staged rotation (drops=%d)", drops)
	}

	fresh := pintest.SignTrust(f.bundle.Key, domain.TrustPolicy{
		CACertPEM: string(f.bundle.CAPEM),
		Counter:   11,
		IssuedAt:  issued,
	})
	if err := f.e.Apply(context.Background(), fresh); err != nil {
		t.Fatal(err)
	}
	if drops != 1 {
		t.Fatalf("fresh v2 must abort the staged rotation (drops=%d)", drops)
	}
}

// Abort: a signed live order for the pinned CA without next_ca drops the held next CA; an unsigned
// one does not. Confirm: a signed live order for the held next CA keeps it (promotion waits).
func TestApplyAbortAndConfirm(t *testing.T) {
	staged := pintest.CAPEM(t, "Staged CA")
	for _, tc := range []struct {
		name      string
		live      []byte
		signed    bool
		wantDrops int
		wantErr   bool
	}{
		{"abort: signed pinned CA", nil, true, 1, false},
		{"unsigned pinned CA", nil, false, 0, true},
		{"confirm: signed next CA", staged, true, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newTrustFixture(t)
			withNext, err := f.bundle.Pin.WithNextCA(staged)
			if err != nil {
				t.Fatal(err)
			}
			f.e.Pin = func() (pin.Pin, error) { return withNext, nil }
			drops := 0
			f.e.Unstage = func() error { drops++; return nil }
			f.e.Stage = func([]byte) error { t.Fatal("staged again"); return nil }
			live := tc.live
			if live == nil {
				live = f.bundle.CAPEM
			}
			order := domain.TrustPolicy{CACertPEM: string(live)}
			if tc.signed {
				order = pintest.SignTrust(f.bundle.Key, order)
			}
			err = f.e.Apply(context.Background(), order)
			if (err != nil) != tc.wantErr || drops != tc.wantDrops {
				t.Fatalf("err=%v drops=%d", err, drops)
			}
		})
	}
}
