package app

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
)

func enrolledStore(t *testing.T) *identity.Store {
	t.Helper()
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	s := identity.NewStore()
	if err := s.Save(context.Background(), ports.Identity{DeviceID: "dev-1", DeviceToken: "tok", Server: "https://192.0.2.9:8443"}); err != nil {
		t.Fatal(err)
	}
	return s
}

// Upgrade path: an agent enrolled before the pin takes it from its installed bundle files.
func TestEnsurePinFromInstalledBundle(t *testing.T) {
	s := enrolledStore(t)
	installDir := t.TempDir()
	b := pintest.New(t, installDir)
	ensurePin(context.Background(), s, installDir)
	got, err := s.LoadPin(context.Background())
	if err != nil {
		t.Fatalf("no pin after agent update: %v", err)
	}
	if got.BoxKeySHA256 != b.Pin.BoxKeySHA256 || got.CASHA256 != b.Pin.CASHA256 || got.Source != pin.SourceAgentUpdate {
		t.Fatalf("pin=%+v want the installed bundle's (source %s)", got, pin.SourceAgentUpdate)
	}
}

func TestEnsurePinNeverReplacesAPin(t *testing.T) {
	s := enrolledStore(t)
	enrolled := pintest.New(t, "")
	if err := s.SavePin(context.Background(), enrolled.Pin); err != nil {
		t.Fatal(err)
	}
	installDir := t.TempDir()
	pintest.New(t, installDir) // a different bundle dropped in the install dir
	ensurePin(context.Background(), s, installDir)
	got, _ := s.LoadPin(context.Background())
	if got.BoxKeySHA256 != enrolled.Pin.BoxKeySHA256 {
		t.Fatal("ensurePin replaced the enrolment pin")
	}
}

func TestEnsurePinWithoutBundleKeyStaysUnpinned(t *testing.T) {
	s := enrolledStore(t)
	ensurePin(context.Background(), s, t.TempDir()) // old bundle: no box-public-key.pem
	if _, err := s.LoadPin(context.Background()); !errors.Is(err, identity.ErrNoPin) {
		t.Fatalf("want ErrNoPin (needs agent update), got %v", err)
	}
}

func TestEnsurePinRefusesWritableBundleKey(t *testing.T) {
	s := enrolledStore(t)
	installDir := t.TempDir()
	b := pintest.New(t, installDir)
	if err := os.Chmod(filepath.Join(installDir, pin.BundleBoxKeyFile), 0o666); err != nil {
		t.Fatal(err)
	}
	ensurePin(context.Background(), s, installDir)
	if _, err := s.LoadPin(context.Background()); !errors.Is(err, identity.ErrNoPin) {
		t.Fatalf("want ErrNoPin when bundle key is world-writable, got %v", err)
	}
	_ = b
}

func TestEnsurePinSkipsWhenNotEnrolled(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	s := identity.NewStore()
	installDir := t.TempDir()
	pintest.New(t, installDir)
	ensurePin(context.Background(), s, installDir)
	if _, err := s.LoadPin(context.Background()); !errors.Is(err, identity.ErrNoPin) {
		t.Fatalf("enrolment pins a new agent, not ensurePin; got %v", err)
	}
}
