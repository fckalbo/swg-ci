package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// enrolServer answers POST /pilot/enroll like the sidecar, with appliancePin as the fingerprints
// (nil: an appliance that sends none).
func enrolServer(t *testing.T, appliancePin map[string]string) (*httptest.Server, *int) {
	t.Helper()
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Path != "/pilot/enroll" {
			t.Errorf("path %s", r.URL.Path)
		}
		body := map[string]any{"device_id": "dev-9", "device_token": "tok-9", "tenant_id": "global", "status": "active"}
		if appliancePin != nil {
			body["appliance_pin"] = appliancePin
		}
		_ = json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func enrolEnv(t *testing.T) (bundleDir string, b pintest.Bundle) {
	t.Helper()
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	t.Setenv("PILOT_CA_CERT", "")
	bundleDir = t.TempDir()
	return bundleDir, pintest.New(t, bundleDir)
}

// assertNotEnrolled: no device token anywhere in state.json.
func assertNotEnrolled(t *testing.T) {
	t.Helper()
	st, _ := state.Load()
	id, _ := identity.NewStore().Load(context.Background())
	if st.DeviceToken != "" || len(st.DeviceTokenEnc) != 0 || id.DeviceToken != "" {
		t.Fatalf("aborted enrolment still saved a device token: %+v", st)
	}
}

func TestEnrollPinsTheBundle(t *testing.T) {
	dir, b := enrolEnv(t)
	// Colon / upper-case CA fingerprint as certificates.fingerprint_sha256_pem writes it: accepted.
	var colon []string
	up := strings.ToUpper(b.Pin.CASHA256)
	for i := 0; i < len(up); i += 2 {
		colon = append(colon, up[i:i+2])
	}
	srv, _ := enrolServer(t, map[string]string{"ca_sha256": strings.Join(colon, ":"), "box_key_sha256": b.Pin.BoxKeySHA256})
	if err := cmdEnroll([]string{"--code", "code-12345678", "--server", srv.URL, "--bundle", dir}); err != nil {
		t.Fatal(err)
	}
	got, err := identity.NewStore().LoadPin(context.Background())
	if err != nil {
		t.Fatalf("no pin after enrolment: %v", err)
	}
	if got.BoxKeySHA256 != b.Pin.BoxKeySHA256 || got.CASHA256 != b.Pin.CASHA256 || got.Source != pin.SourceEnrol {
		t.Fatalf("pin=%+v", got)
	}
	id, _ := identity.NewStore().Load(context.Background())
	if id.DeviceID != "dev-9" || id.DeviceToken != "tok-9" {
		t.Fatalf("identity=%+v", id)
	}
}

func TestEnrollAbortsOnForeignApplianceKey(t *testing.T) {
	dir, b := enrolEnv(t)
	other := pintest.New(t, "")
	srv, _ := enrolServer(t, map[string]string{"ca_sha256": b.Pin.CASHA256, "box_key_sha256": other.Pin.BoxKeySHA256})
	err := cmdEnroll([]string{"--code", "code-12345678", "--server", srv.URL, "--bundle", dir})
	if err == nil || !strings.Contains(err.Error(), "not the bundle key") {
		t.Fatalf("want abort on key mismatch, got %v", err)
	}
	assertNotEnrolled(t)
	if _, err := identity.NewStore().LoadPin(context.Background()); !errors.Is(err, identity.ErrNoPin) {
		t.Fatalf("aborted enrolment left a pin: %v", err)
	}
}

func TestEnrollAbortsOnForeignCA(t *testing.T) {
	dir, b := enrolEnv(t)
	other := pintest.New(t, "")
	srv, _ := enrolServer(t, map[string]string{"ca_sha256": other.Pin.CASHA256, "box_key_sha256": b.Pin.BoxKeySHA256})
	err := cmdEnroll([]string{"--code", "code-12345678", "--server", srv.URL, "--bundle", dir})
	if err == nil || !strings.Contains(err.Error(), "not the bundle CA") {
		t.Fatalf("want abort on CA mismatch, got %v", err)
	}
	assertNotEnrolled(t)
}

func TestEnrollAbortsWithoutFingerprints(t *testing.T) {
	dir, _ := enrolEnv(t)
	srv, _ := enrolServer(t, nil)
	err := cmdEnroll([]string{"--code", "code-12345678", "--server", srv.URL, "--bundle", dir})
	if err == nil || !strings.Contains(err.Error(), "no appliance fingerprints") {
		t.Fatalf("want abort without fingerprints, got %v", err)
	}
	assertNotEnrolled(t)
}

func TestEnrollRefusedBeforeSpendingTheCodeWithoutBundleKey(t *testing.T) {
	dir, b := enrolEnv(t)
	if err := os.Remove(filepath.Join(dir, pin.BundleBoxKeyFile)); err != nil {
		t.Fatal(err)
	}
	srv, hits := enrolServer(t, map[string]string{"ca_sha256": b.Pin.CASHA256, "box_key_sha256": b.Pin.BoxKeySHA256})
	err := cmdEnroll([]string{"--code", "code-12345678", "--server", srv.URL, "--bundle", dir})
	if err == nil || !strings.Contains(err.Error(), pin.BundleBoxKeyFile) {
		t.Fatalf("want refusal naming %s, got %v", pin.BundleBoxKeyFile, err)
	}
	if *hits != 0 {
		t.Fatalf("enrolment code sent although the bundle has no appliance key (%d)", *hits)
	}
	assertNotEnrolled(t)
}
