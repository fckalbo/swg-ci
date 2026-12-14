package client

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/transport"
)

func tlsInsecureSkip(c *http.Client) bool {
	tr, ok := c.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil {
		return false
	}
	return tr.TLSClientConfig.InsecureSkipVerify
}

func TestEnrollPlainHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/pilot/enroll" {
			t.Fatalf("path %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"device_id":"dev-abc","device_token":"tok-xyz"}`))
	}))
	defer srv.Close()

	api, err := New(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := api.Enroll("code12345678", "host", "linux")
	if err != nil {
		t.Fatal(err)
	}
	if resp.DeviceID != "dev-abc" || resp.DeviceToken != "tok-xyz" {
		t.Fatalf("unexpected %+v", resp)
	}
}

func TestNewIgnoresInsecureSkipWhenPinned(t *testing.T) {
	t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "1")
	transport.AppliancePinned = func() bool { return true }
	t.Cleanup(func() { transport.AppliancePinned = nil; t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "") })
	api, err := New("https://203.0.113.9:8443", "")
	if err != nil {
		t.Fatal(err)
	}
	if tlsInsecureSkip(api.HTTPClient) {
		t.Fatal("enrol/API client must not skip TLS when pinned")
	}
}

func TestNewAllowsInsecureSkipWhenUnpinned(t *testing.T) {
	t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "1")
	transport.AppliancePinned = func() bool { return false }
	t.Cleanup(func() { transport.AppliancePinned = nil; t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "") })
	api, err := New("https://203.0.113.9:8443", "")
	if err != nil {
		t.Fatal(err)
	}
	if !tlsInsecureSkip(api.HTTPClient) {
		t.Fatal("lab client may skip TLS when unpinned")
	}
}

func TestLoadCAPool(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(path, []byte("not a pem"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCAPool(path); err == nil {
		t.Fatal("expected invalid PEM error")
	}
}
