package controlplane

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/transport"
)

func TestRefreshDeviceTokenContract(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/pilot/refresh" || r.Method != http.MethodPost {
			t.Fatalf("path %s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer old" {
			t.Fatalf("missing bearer")
		}
		_ = json.NewEncoder(w).Encode(RefreshResponse{DeviceID: "dev-1", DeviceToken: "new", TenantID: "global"})
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
	tok, err := c.RefreshDeviceToken(context.Background(), "old")
	if err != nil {
		t.Fatal(err)
	}
	if tok != "new" {
		t.Fatalf("tok=%s", tok)
	}
}

func TestFetchDesiredStateContract(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/pilot/desired-state" {
			t.Fatalf("path %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Fatalf("missing bearer")
		}
		_ = json.NewEncoder(w).Encode(domain.DesiredState{
			Version: 7,
			Network: domain.NetworkPolicy{ProxyMode: "pac", GatewayHost: "gw.local"},
			DLP:     domain.DLPPolicy{Visibility: true, SyncRoots: []string{"OneDrive"}},
		})
	}))
	defer srv.Close()

	c := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
	ds, err := c.FetchDesiredState(context.Background(), "tok")
	if err != nil {
		t.Fatal(err)
	}
	if ds.Version != 7 || ds.Network.ProxyMode != "pac" {
		t.Fatalf("unexpected state %#v", ds)
	}
}

func TestDownloadPackageRelativeURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/pilot/packages/chrome/v1" {
			t.Fatalf("path %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Fatalf("missing bearer")
		}
		_, _ = w.Write([]byte("msi"))
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
	dest := t.TempDir() + "/chrome.msi"
	if err := c.DownloadPackage(context.Background(), "tok", "/pilot/packages/chrome/v1", dest); err != nil {
		t.Fatal(err)
	}
}

func TestDownloadPackageReportsProgress(t *testing.T) {
	payload := make([]byte, 64*1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "65536")
		_, _ = w.Write(payload)
	}))
	defer srv.Close()
	var last int64
	c := &Client{BaseURL: srv.URL, HTTP: srv.Client(), OnDownloadProgress: func(bytes, total int64) {
		last = bytes
		if total != 65536 {
			t.Fatalf("total %d", total)
		}
	}}
	dest := t.TempDir() + "/p.msi"
	if err := c.DownloadPackage(context.Background(), "tok", "/pilot/packages/firefox/v1", dest); err != nil {
		t.Fatal(err)
	}
	if last < 65536 {
		t.Fatalf("progress last=%d", last)
	}
}

func TestRequestSoftwareContract(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/pilot/software/request" {
			t.Fatalf("%s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Fatalf("missing bearer")
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"status":"ok","browser_ids":["chrome"]}`))
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
	if err := c.RequestSoftware(context.Background(), "tok", "chrome"); err != nil {
		t.Fatal(err)
	}
}

func TestPostDLPDecisionOutcomesContract(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/pilot/dlp/decision-outcomes" {
			t.Fatalf("%s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Fatalf("missing bearer")
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"accepted":1}`))
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
	err := c.PostDLPDecisionOutcomes(context.Background(), "tok", []domain.DLPDecisionOutcome{{
		CorrelationID: "corr-1234", LocalAction: "blocked",
	}})
	if err != nil {
		t.Fatal(err)
	}
}

func TestHeartbeatIncludesSourceIdentity(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/pilot/heartbeat" {
			t.Fatalf("%s %s", r.Method, r.URL.Path)
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Fatal(err)
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
	err := c.Heartbeat(context.Background(), "tok", domain.TelemetrySummary{
		Hostname: "WIN11-01",
		OSUser:   `WIN11-01\Administrateur`,
		ProxyOK:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got["hostname"] != "WIN11-01" || got["os_user"] != `WIN11-01\Administrateur` {
		t.Fatalf("got %+v", got)
	}
}

// AG-01: the heartbeat carries the count of quarantined DLP spool records.
func TestHeartbeatCarriesDLPSpoolQuarantined(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Fatal(err)
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
	if err := c.Heartbeat(context.Background(), "tok", domain.TelemetrySummary{DLPSpoolDepth: 4, DLPSpoolQuarantined: 3, DLPSpoolQuarantineDropped: 5}); err != nil {
		t.Fatal(err)
	}
	if got["dlp_spool_quarantined"] != float64(3) || got["dlp_spool_depth"] != float64(4) || got["dlp_spool_quarantine_dropped"] != float64(5) {
		t.Fatalf("got %+v", got)
	}
}

func TestAckDesiredStateContract(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/pilot/desired-state/ack" {
			t.Fatalf("%s %s", r.Method, r.URL.Path)
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
	if err := c.AckDesiredState(context.Background(), "tok", domain.TelemetrySummary{AppliedVersion: 7}); err != nil {
		t.Fatal(err)
	}
}

func TestProbeStatusRequiresMatchingDeviceID(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/pilot/status" {
			t.Fatalf("%s %s", r.Method, r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"device_id": "dev-1"})
	}))
	defer srv.Close()
	c := &Client{BaseURL: srv.URL, HTTP: srv.Client()}
	if err := c.ProbeStatus(context.Background(), "tok", "dev-1"); err != nil {
		t.Fatal(err)
	}
	if err := c.ProbeStatus(context.Background(), "tok", "other"); err == nil {
		t.Fatal("expected device_id mismatch")
	}
}

func TestControlPlaneClientIgnoresInsecureSkipWhenPinned(t *testing.T) {
	t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "1")
	transport.AppliancePinned = func() bool { return true }
	t.Cleanup(func() { transport.AppliancePinned = nil; t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "") })
	c, err := New("https://203.0.113.9:8443", "")
	if err != nil {
		t.Fatal(err)
	}
	tr, ok := c.HTTP.Transport.(*http.Transport)
	if !ok || tr.TLSClientConfig == nil || tr.TLSClientConfig.InsecureSkipVerify {
		t.Fatal("migration probe / package download client must not skip TLS when pinned")
	}
}

// F-002: the pinned channel is HTTPS verified against the pinned CA. Plain HTTP never is, pin or
// not, and neither is a client built by hand.
func TestPinnedChannel(t *testing.T) {
	ca := pintest.NewCA(t, "Pinned CA")
	path := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(path, ca.PEM, 0o644); err != nil {
		t.Fatal(err)
	}
	unpinnedHTTPS, err := New("https://192.0.2.9:8443", path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(ca.Cert.Raw)
	transport.PinnedCA = func() (string, bool) { return hex.EncodeToString(sum[:]), true }
	t.Cleanup(func() { transport.PinnedCA = nil })
	pinnedHTTPS, err := New("https://192.0.2.9:8443", path)
	if err != nil {
		t.Fatal(err)
	}
	pinnedHTTP, err := New("http://192.0.2.9:8010", path)
	if err != nil {
		t.Fatal(err)
	}
	transport.PinnedCA = nil
	unpinnedHTTP, err := New("http://192.0.2.9:8010", path)
	if err != nil {
		t.Fatal(err)
	}
	unpinnedSystemRoots, err := New("https://192.0.2.9:8443", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "1")
	unpinnedSkip, err := New("https://192.0.2.9:8443", path)
	if err != nil {
		t.Fatal(err)
	}
	var none *Client
	for name, tc := range map[string]struct {
		c              *Client
		pinned, caFile bool
	}{
		"https with the pinned CA":    {pinnedHTTPS, true, false},
		"http with a pin":             {pinnedHTTP, false, false},
		"https, no pin, CA file":      {unpinnedHTTPS, false, true},
		"http, no pin, CA file":       {unpinnedHTTP, false, false},
		"https, no pin, system roots": {unpinnedSystemRoots, false, false},
		// F-128: a shipped build ignores skip-verify, so the CA file still anchors the channel;
		// a lab build skips verification, so no CA file anchors it.
		"https, no pin, CA file, skip-verify": {unpinnedSkip, false, !labBuild},
		"built by hand":                       {&Client{BaseURL: "https://192.0.2.9:8443", HTTP: http.DefaultClient}, false, false},
		"nil":                                 {none, false, false},
	} {
		if got := tc.c.PinnedChannel(); got != tc.pinned {
			t.Errorf("%s: PinnedChannel()=%v want %v", name, got, tc.pinned)
		}
		if got := tc.c.CAFileChannel(); got != tc.caFile {
			t.Errorf("%s: CAFileChannel()=%v want %v", name, got, tc.caFile)
		}
	}
}
