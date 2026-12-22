package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// P3 ENROL-CODE-PS-EVENTLOG: Enroll-SWG-Agent.ps1 (from the .bat, the MSI SwgEnroll action and the
// Setup wizard) hands the code over in SWG_ENROLL_CODE, never as --code on a process command line.
// The CLI reads it once and removes it from its own environment, so nothing it starts inherits it.

// enrolCodeServer answers POST /pilot/enroll like the sidecar and records the code it was sent.
func enrolCodeServer(t *testing.T, appliancePin map[string]string) (*httptest.Server, *[]string) {
	t.Helper()
	var codes []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Code string `json:"code"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		codes = append(codes, in.Code)
		_ = json.NewEncoder(w).Encode(map[string]any{"device_id": "dev-9", "device_token": "tok-9",
			"tenant_id": "global", "status": "active", "appliance_pin": appliancePin})
	}))
	t.Cleanup(srv.Close)
	return srv, &codes
}

func TestEnrollTakesTheCodeFromTheEnvironment(t *testing.T) {
	dir, b := enrolEnv(t)
	srv, codes := enrolCodeServer(t, map[string]string{"ca_sha256": b.Pin.CASHA256, "box_key_sha256": b.Pin.BoxKeySHA256})
	t.Setenv("SWG_ENROLL_CODE", "-env-code_12345678")
	if err := cmdEnroll([]string{"--server", srv.URL, "--bundle", dir}); err != nil {
		t.Fatal(err)
	}
	if len(*codes) != 1 || (*codes)[0] != "-env-code_12345678" {
		t.Fatalf("appliance got codes %q, want the one from SWG_ENROLL_CODE", *codes)
	}
	if v, set := os.LookupEnv("SWG_ENROLL_CODE"); set {
		t.Fatalf("SWG_ENROLL_CODE still set after the enrolment (%d chars): a child would inherit it", len(v))
	}
}

func TestEnrollRemovesTheEnvironmentCodeEvenWithCodeFlag(t *testing.T) {
	dir, b := enrolEnv(t)
	srv, codes := enrolCodeServer(t, map[string]string{"ca_sha256": b.Pin.CASHA256, "box_key_sha256": b.Pin.BoxKeySHA256})
	t.Setenv("SWG_ENROLL_CODE", "env-code-unused")
	if err := cmdEnroll([]string{"--code", "flag-code-1234", "--server", srv.URL, "--bundle", dir}); err != nil {
		t.Fatal(err)
	}
	if len(*codes) != 1 || (*codes)[0] != "flag-code-1234" {
		t.Fatalf("appliance got codes %q, want the --code value", *codes)
	}
	if _, set := os.LookupEnv("SWG_ENROLL_CODE"); set {
		t.Fatal("SWG_ENROLL_CODE still set after the enrolment")
	}
}

func TestEnrollWithoutAnyCodeSendsNothing(t *testing.T) {
	dir, b := enrolEnv(t)
	srv, codes := enrolCodeServer(t, map[string]string{"ca_sha256": b.Pin.CASHA256, "box_key_sha256": b.Pin.BoxKeySHA256})
	t.Setenv("SWG_ENROLL_CODE", "")
	err := cmdEnroll([]string{"--server", srv.URL, "--bundle", dir})
	if err == nil || !strings.Contains(err.Error(), "SWG_ENROLL_CODE") {
		t.Fatalf("want a usage error naming SWG_ENROLL_CODE, got %v", err)
	}
	if len(*codes) != 0 {
		t.Fatalf("nothing may be sent without a code (%d requests)", len(*codes))
	}
	assertNotEnrolled(t)
}
