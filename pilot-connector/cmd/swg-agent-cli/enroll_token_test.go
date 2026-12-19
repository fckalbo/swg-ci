package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// F-115: a successful enrolment clears the signing high-water marks (the new pin is the trust
// root); a failed one keeps them.
func TestEnrollResetsSigningCountersOnlyOnSuccess(t *testing.T) {
	dir, b := enrolEnv(t)
	fakeDPAPIForTest(t)
	high := map[string]any{
		"signed_counters":    map[string]any{"swg-agent-trust-v2": 99999999999999},
		"applied_version":    7,
		"desired_state_json": `{"version":7}`,
	}

	// Failure: the bundle does not match the box that answered -> nothing saved, marks kept.
	if err := state.PatchKeys(high); err != nil {
		t.Fatal(err)
	}
	bad, _ := enrolServer(t, map[string]string{"ca_sha256": strings.Repeat("0", len(b.Pin.CASHA256)), "box_key_sha256": b.Pin.BoxKeySHA256})
	if err := cmdEnroll([]string{"--code", "code-12345678", "--server", bad.URL, "--bundle", dir}); err == nil {
		t.Fatal("enrolment against a non-matching box must fail")
	}
	if !hasSignedCounters(t) {
		t.Fatal("a failed enrolment cleared the signing counters")
	}

	// Success: marks cleared.
	srv, _ := enrolServer(t, map[string]string{"ca_sha256": b.Pin.CASHA256, "box_key_sha256": b.Pin.BoxKeySHA256})
	if err := cmdEnroll([]string{"--code", "code-12345678", "--server", srv.URL, "--bundle", dir}); err != nil {
		t.Fatal(err)
	}
	if hasSignedCounters(t) {
		t.Fatal("signing counters survived a successful enrolment")
	}
	for _, k := range []string{"applied_version", "desired_state_json"} {
		if hasStateKey(t, k) {
			t.Fatalf("%s from the previous enrolment survived a successful enrolment", k)
		}
	}
}

func hasSignedCounters(t *testing.T) bool {
	t.Helper()
	return hasStateKey(t, "signed_counters")
}

func hasStateKey(t *testing.T, key string) bool {
	t.Helper()
	raw, err := os.ReadFile(state.Path())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false
		}
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	_, ok := m[key]
	return ok
}

// F-208: right after enrolment, state.json must carry device_token_enc only (no clear device_token).
func TestEnrollWritesOnlyProtectedToken(t *testing.T) {
	dir, b := enrolEnv(t)
	fakeDPAPIForTest(t)

	srv, _ := enrolServer(t, map[string]string{"ca_sha256": b.Pin.CASHA256, "box_key_sha256": b.Pin.BoxKeySHA256})
	if err := cmdEnroll([]string{"--code", "code-12345678", "--server", srv.URL, "--bundle", dir}); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(state.Path())
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["device_token"]; ok {
		t.Fatalf("clear device_token present after enrol: %s", raw)
	}
	if _, ok := m["device_token_enc"]; !ok {
		t.Fatalf("device_token_enc missing after enrol: %s", raw)
	}
	id, err := identity.NewStore().Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if id.DeviceToken != "tok-9" {
		t.Fatalf("token not loadable via DPAPI stand-in: %+v", id)
	}
}

func fakeDPAPIForTest(t *testing.T) {
	t.Helper()
	identity.SetProtectorsForTest(
		func(plain []byte) ([]byte, error) { return append([]byte("DPAPI:"), plain...), nil },
		func(blob []byte) ([]byte, error) {
			if !bytes.HasPrefix(blob, []byte("DPAPI:")) {
				return nil, errors.New("bad DPAPI blob")
			}
			return blob[len("DPAPI:"):], nil
		},
	)
	t.Cleanup(identity.ClearProtectorsForTest)
}

// F-208: a clear token found at load is migrated to the protected form and the clear copy dropped.
func TestLoadMigratesClearTokenToProtected(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	fakeDPAPIForTest(t)

	if err := state.Save(state.File{DeviceID: "dev-1", DeviceToken: "tok-clear", Server: "http://192.0.2.1:8010"}); err != nil {
		t.Fatal(err)
	}
	id, err := identity.NewStore().Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if id.DeviceToken != "tok-clear" {
		t.Fatalf("got %+v", id)
	}
	raw, err := os.ReadFile(state.Path())
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if v, ok := m["device_token"]; ok && v != nil && v != "" {
		t.Fatalf("clear device_token still present after migrate: %s", raw)
	}
	if _, ok := m["device_token_enc"]; !ok {
		t.Fatalf("device_token_enc missing after migrate: %s", raw)
	}
}

// Frozen baseline: SaveCACertPath keeps device_token_enc.
func TestEnrollSaveCACertPathKeepsDeviceTokenEnc(t *testing.T) {
	dir, b := enrolEnv(t)
	fakeDPAPIForTest(t)

	srv, _ := enrolServer(t, map[string]string{"ca_sha256": b.Pin.CASHA256, "box_key_sha256": b.Pin.BoxKeySHA256})
	if err := cmdEnroll([]string{"--code", "code-12345678", "--server", srv.URL, "--bundle", dir}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(state.Path())
	if err != nil {
		t.Fatal(err)
	}
	var mBefore map[string]any
	_ = json.Unmarshal(before, &mBefore)
	encBefore := mBefore["device_token_enc"]
	if err := state.SaveCACertPath(dir + "/ca.crt"); err != nil {
		t.Fatal(err)
	}
	after, err := os.ReadFile(state.Path())
	if err != nil {
		t.Fatal(err)
	}
	var mAfter map[string]any
	_ = json.Unmarshal(after, &mAfter)
	if mAfter["device_token_enc"] == nil {
		t.Fatalf("device_token_enc wiped by SaveCACertPath: %s", after)
	}
	encBeforeJSON, _ := json.Marshal(encBefore)
	encAfterJSON, _ := json.Marshal(mAfter["device_token_enc"])
	if !bytes.Equal(encBeforeJSON, encAfterJSON) {
		t.Fatalf("device_token_enc changed: before=%s after=%s", encBeforeJSON, encAfterJSON)
	}
}
