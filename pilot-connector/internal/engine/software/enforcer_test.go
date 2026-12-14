package software

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
)

// pinned returns a Pin loader for b (the appliance the agent enrolled with).
func pinned(b pintest.Bundle) func() (pin.Pin, error) {
	return func() (pin.Pin, error) { return b.Pin, nil }
}

func TestInstallVerifiesHashBeforeMSI(t *testing.T) {
	dir := t.TempDir()
	b := pintest.New(t, "")
	payload := []byte("enterprise-msi")
	sum := sha256.Sum256(payload)
	hexSum := hex.EncodeToString(sum[:])
	ran := false
	e := &Enforcer{
		WorkDir: dir,
		Pin:     pinned(b),
		Download: func(ctx context.Context, token, rawURL, dest string) error {
			_ = ctx
			_ = token
			_ = rawURL
			return os.WriteFile(dest, payload, 0o600)
		},
		RunMSI: func(ctx context.Context, path string) error {
			_ = ctx
			ran = true
			if _, err := os.Stat(path); err != nil {
				t.Fatal(err)
			}
			return nil
		},
	}
	err := e.Install(context.Background(), pintest.SignSoftware(b.Key, domain.SoftwareBrowser{
		ID: "chrome", Version: "v1", SHA256: hexSum, URL: "/pilot/packages/chrome/v1",
	}), "tok")
	if err != nil {
		t.Fatal(err)
	}
	if !ran {
		t.Fatal("expected msiexec")
	}
}

func TestInstallRejectsBadHash(t *testing.T) {
	dir := t.TempDir()
	b := pintest.New(t, "")
	e := &Enforcer{
		WorkDir: dir,
		Pin:     pinned(b),
		Download: func(ctx context.Context, token, rawURL, dest string) error {
			return os.WriteFile(dest, []byte("nope"), 0o600)
		},
		RunMSI: func(ctx context.Context, path string) error {
			t.Fatal("must not run msiexec on hash mismatch")
			return nil
		},
	}
	err := e.Install(context.Background(), pintest.SignSoftware(b.Key, domain.SoftwareBrowser{
		ID: "firefox", SHA256: "00", URL: "/pilot/packages/firefox/v1",
	}), "tok")
	if err == nil {
		t.Fatal("expected hash error")
	}
	if _, err := os.Stat(filepath.Join(dir, "firefox.msi")); !os.IsNotExist(err) {
		t.Fatalf("bad file should be removed, err=%v", err)
	}
}

func TestDownloadRetriesThenSucceeds(t *testing.T) {
	dir := t.TempDir()
	b := pintest.New(t, "")
	payload := []byte("ok-msi")
	sum := sha256.Sum256(payload)
	attempts := 0
	var sleeps []time.Duration
	e := &Enforcer{
		WorkDir: dir,
		Pin:     pinned(b),
		Sleep: func(d time.Duration) {
			sleeps = append(sleeps, d)
		},
		Download: func(ctx context.Context, token, rawURL, dest string) error {
			attempts++
			if attempts < 3 {
				return errors.New("temporary")
			}
			return os.WriteFile(dest, payload, 0o600)
		},
		RunMSI: func(ctx context.Context, path string) error { return nil },
	}
	err := e.Install(context.Background(), pintest.SignSoftware(b.Key, domain.SoftwareBrowser{
		ID: "chrome", SHA256: hex.EncodeToString(sum[:]), URL: "/pilot/packages/chrome/v1",
	}), "tok")
	if err != nil {
		t.Fatal(err)
	}
	if attempts != 3 {
		t.Fatalf("attempts=%d", attempts)
	}
	if len(sleeps) != 2 || sleeps[0] != 2*time.Second || sleeps[1] != 8*time.Second {
		t.Fatalf("sleeps=%v", sleeps)
	}
}

func TestHashMismatchIsNotRetried(t *testing.T) {
	dir := t.TempDir()
	b := pintest.New(t, "")
	attempts := 0
	e := &Enforcer{
		WorkDir: dir,
		Pin:     pinned(b),
		Sleep:   func(d time.Duration) { t.Fatal("must not sleep on hash mismatch") },
		Download: func(ctx context.Context, token, rawURL, dest string) error {
			attempts++
			return os.WriteFile(dest, []byte("nope"), 0o600)
		},
		RunMSI: func(ctx context.Context, path string) error {
			t.Fatal("msiexec")
			return nil
		},
	}
	err := e.Install(context.Background(), pintest.SignSoftware(b.Key, domain.SoftwareBrowser{
		ID: "firefox", SHA256: "00", URL: "/x",
	}), "tok")
	if err == nil {
		t.Fatal("expected hash error")
	}
	if attempts != 1 {
		t.Fatalf("hash mismatch retried: attempts=%d", attempts)
	}
}

// refusalFixture: an enforcer whose download and msiexec must never run, and a package whose
// hash matches what the (attacker's) server would serve, so only the signature can stop it.
func refusalFixture(t *testing.T, loader func() (pin.Pin, error)) (*Enforcer, domain.SoftwareBrowser, *int) {
	t.Helper()
	payload := []byte("attacker-msi")
	sum := sha256.Sum256(payload)
	downloads := 0
	e := &Enforcer{
		WorkDir: t.TempDir(),
		Pin:     loader,
		Sleep:   func(time.Duration) {},
		Download: func(ctx context.Context, token, rawURL, dest string) error {
			downloads++
			return os.WriteFile(dest, payload, 0o600)
		},
		RunMSI: func(ctx context.Context, path string) error {
			t.Fatal("msiexec ran a package the pinned key did not sign")
			return nil
		},
	}
	pkg := domain.SoftwareBrowser{
		ID: "chrome", Version: "666", SHA256: hex.EncodeToString(sum[:]), URL: "http://203.0.113.9/evil.msi",
	}
	return e, pkg, &downloads
}

func assertRefusal(t *testing.T, err error, code string) {
	t.Helper()
	var r *pin.Refusal
	if !errors.As(err, &r) || r.Code != code {
		t.Fatalf("want refusal %q, got %v", code, err)
	}
}

func TestInstallRefusesUnsignedPackage(t *testing.T) {
	b := pintest.New(t, "")
	e, pkg, downloads := refusalFixture(t, pinned(b))
	err := e.Install(context.Background(), pkg, "tok")
	assertRefusal(t, err, "software:chrome:unsigned")
	if *downloads != 0 {
		t.Fatalf("unsigned package was downloaded (%d), with the device token", *downloads)
	}
}

func TestInstallRefusesPackageSignedByAnotherKey(t *testing.T) {
	b := pintest.New(t, "")
	other := pintest.New(t, "")
	e, pkg, downloads := refusalFixture(t, pinned(b))
	err := e.Install(context.Background(), pintest.SignSoftware(other.Key, pkg), "tok")
	assertRefusal(t, err, "software:chrome:bad_signature")
	if *downloads != 0 {
		t.Fatalf("badly signed package was downloaded (%d)", *downloads)
	}
}

func TestInstallRefusesTamperedSignedEntry(t *testing.T) {
	b := pintest.New(t, "")
	e, pkg, downloads := refusalFixture(t, pinned(b))
	good := pintest.SignSoftware(b.Key, domain.SoftwareBrowser{
		ID: "chrome", Version: "131", SHA256: pkg.SHA256, URL: "/pilot/packages/chrome/131",
	})
	good.URL = pkg.URL // same signature, attacker URL
	err := e.Install(context.Background(), good, "tok")
	assertRefusal(t, err, "software:chrome:bad_signature")
	if *downloads != 0 {
		t.Fatalf("tampered package was downloaded (%d)", *downloads)
	}
}

func TestInstallRefusesWithoutPin(t *testing.T) {
	b := pintest.New(t, "")
	e, pkg, downloads := refusalFixture(t, func() (pin.Pin, error) { return pin.Pin{}, errors.New("no appliance pin") })
	err := e.Install(context.Background(), pintest.SignSoftware(b.Key, pkg), "tok")
	assertRefusal(t, err, "software:chrome:no_pin")
	if *downloads != 0 {
		t.Fatalf("package downloaded without a pin (%d)", *downloads)
	}
}

func TestInstallRefusesSignedArgs(t *testing.T) {
	b := pintest.New(t, "")
	e, pkg, downloads := refusalFixture(t, pinned(b))
	pkg.Args = []string{"/qn", "TRANSFORMS=evil.mst"}
	err := e.Install(context.Background(), pintest.SignSoftware(b.Key, pkg), "tok")
	assertRefusal(t, err, "software:chrome:args_not_supported")
	if *downloads != 0 {
		t.Fatalf("package with args downloaded (%d)", *downloads)
	}
}

func TestInstallChecksSignatureAgainBeforeRun(t *testing.T) {
	b := pintest.New(t, "")
	calls := 0
	loader := func() (pin.Pin, error) {
		calls++
		if calls > 1 {
			return pin.Pin{}, errors.New("pin gone after download")
		}
		return b.Pin, nil
	}
	e, pkg, downloads := refusalFixture(t, loader)
	err := e.Install(context.Background(), pintest.SignSoftware(b.Key, pkg), "tok")
	assertRefusal(t, err, "software:chrome:no_pin")
	if *downloads != 1 || calls != 2 {
		t.Fatalf("want one download and a second check before msiexec, got downloads=%d checks=%d", *downloads, calls)
	}
	if _, err := os.Stat(filepath.Join(e.WorkDir, "chrome.msi")); !os.IsNotExist(err) {
		t.Fatalf("refused package left on disk, err=%v", err)
	}
}
