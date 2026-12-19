package trust

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
)

// trustedInstalled makes Verify report a CA file as trusted only once Install accepted it.
func (f *trustFixture) trustedInstalled() {
	f.e.Verify = func(path string) (bool, string) {
		for _, p := range f.installed {
			if p == path {
				return true, "fake store"
			}
		}
		return false, ""
	}
}

// W5 WIN11 sitting: a PC enrolled before its box offered an interception CA never installed one
// later; the diff now compares this observation with the signed order.
func TestObserveInterceptionReportsTheInstalledSignedCA(t *testing.T) {
	f := newTrustFixture(t)
	f.trustedInstalled()
	if got := f.e.ObserveInterception(); got != "" {
		t.Fatalf("before any order: %q", got)
	}
	inter := pintest.CAPEM(t, "Amastan Interception CA")
	order := pintest.SignTrust(f.bundle.Key, domain.TrustPolicy{
		CACertPEM:         string(f.bundle.CAPEM),
		InterceptionCAPEM: string(inter),
	})
	if err := f.e.Apply(context.Background(), order); err != nil {
		t.Fatal(err)
	}
	want, err := domain.CertFingerprintSHA256(inter)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.e.ObserveInterception(); got != want {
		t.Fatalf("observed %q, want %q", got, want)
	}
}

func TestObserveInterceptionIsEmptyWhenTheStoreDoesNotTrustIt(t *testing.T) {
	f := newTrustFixture(t)
	f.e.Verify = func(string) (bool, string) { return false, "" }
	if err := os.WriteFile(InterceptionCAPath(), pintest.CAPEM(t, "Amastan Interception CA"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := f.e.ObserveInterception(); got != "" {
		t.Fatalf("untrusted file read as installed: %q", got)
	}
}

func TestFailedInterceptionInstallLeavesNothingThatReadsAsInstalled(t *testing.T) {
	f := newTrustFixture(t)
	f.e.Install = func(path string, system bool) error {
		if path == InterceptionCAPath() {
			return errors.New("store refused")
		}
		f.installed = append(f.installed, path)
		return nil
	}
	f.e.Verify = func(string) (bool, string) { return true, "name match" } // the store's name fallback
	order := pintest.SignTrust(f.bundle.Key, domain.TrustPolicy{
		CACertPEM:         string(f.bundle.CAPEM),
		InterceptionCAPEM: string(pintest.CAPEM(t, "Amastan Interception CA")),
	})
	if err := f.e.Apply(context.Background(), order); err == nil {
		t.Fatal("a refused interception install must fail the apply")
	}
	if _, err := os.Stat(InterceptionCAPath()); !os.IsNotExist(err) {
		t.Fatalf("interception file left after a failed install (stat err=%v)", err)
	}
	if got := f.e.ObserveInterception(); got != "" {
		t.Fatalf("failed install read as installed: %q", got)
	}
}

func TestUnsignedInterceptionCAIsNotInstalled(t *testing.T) {
	f := newTrustFixture(t)
	f.trustedInstalled()
	other := pintest.New(t, "")
	forged := pintest.SignTrust(other.Key, domain.TrustPolicy{
		CACertPEM:         string(f.bundle.CAPEM),
		InterceptionCAPEM: string(pintest.CAPEM(t, "Attacker CA")),
	})
	if err := f.e.Apply(context.Background(), forged); err == nil {
		t.Fatal("an order signed by another key must be refused")
	}
	if got := f.e.ObserveInterception(); got != "" {
		t.Fatalf("forged interception CA installed: %q", got)
	}
}

// Review P3: an install the store accepts but does not show must fail the action (and leave no
// file that reads as installed), not pass quietly and loop every tick.
func TestInterceptionInstalledButNotTrustedFailsTheAction(t *testing.T) {
	f := newTrustFixture(t)
	f.e.Verify = func(string) (bool, string) { return false, "" }
	order := pintest.SignTrust(f.bundle.Key, domain.TrustPolicy{
		CACertPEM:         string(f.bundle.CAPEM),
		InterceptionCAPEM: string(pintest.CAPEM(t, "Amastan Interception CA")),
	})
	if err := f.e.Apply(context.Background(), order); err == nil {
		t.Fatal("an install the store does not show must fail the apply")
	}
	if _, err := os.Stat(InterceptionCAPath()); !os.IsNotExist(err) {
		t.Fatalf("interception file left (stat err=%v)", err)
	}
}
