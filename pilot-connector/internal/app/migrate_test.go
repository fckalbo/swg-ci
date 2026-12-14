package app

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/config"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/controlplane"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
)

// statusServer answers GET /pilot/status for dev-1 and counts the requests it saw.
func statusServer(t *testing.T, tlsOn bool) (*httptest.Server, *int) {
	t.Helper()
	hits := 0
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.URL.Path != "/pilot/status" {
			t.Errorf("path %s", r.URL.Path)
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"device_id": "dev-1"})
	})
	var srv *httptest.Server
	if tlsOn {
		srv = httptest.NewTLSServer(h)
	} else {
		srv = httptest.NewServer(h)
	}
	t.Cleanup(srv.Close)
	return srv, &hits
}

// caFileFor writes the TLS server's certificate as the CA file the agent trusts (the bundle CA role).
func caFileFor(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.crt")
	raw := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func enrolledApp(t *testing.T, server, caPath string) (*App, *controlplane.Client) {
	t.Helper()
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	t.Setenv("PILOT_CA_CERT", "")
	store := identity.NewStore()
	if err := store.Save(context.Background(), ports.Identity{DeviceID: "dev-1", DeviceToken: "tok", Server: server}); err != nil {
		t.Fatal(err)
	}
	oldClient, err := controlplane.New(server, "")
	if err != nil {
		t.Fatal(err)
	}
	return &App{Cfg: config.Config{CACertPath: caPath}, Store: store, Clients: NewClientProvider(oldClient)}, oldClient
}

func TestMigrateProbeFailLeavesServer(t *testing.T) {
	fail := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer fail.Close()
	a, oldClient := enrolledApp(t, "http://192.0.2.1:8010", caFileFor(t, fail))
	ctx := context.Background()
	_, err := a.MigrateControlPlane(ctx, fail.URL)
	if err == nil {
		t.Fatal("expected probe failure")
	}
	id, _ := a.Store.Load(ctx)
	if id.Server != "http://192.0.2.1:8010" {
		t.Fatalf("server changed on probe fail: %s", id.Server)
	}
	if a.Clients.Live() != oldClient {
		t.Fatal("provider swapped on probe fail")
	}
}

func TestMigrateProbeOKPersistSwap(t *testing.T) {
	ok, _ := statusServer(t, true)
	a, oldClient := enrolledApp(t, "http://192.0.2.1:8010", caFileFor(t, ok))
	ctx := context.Background()
	undo, err := a.MigrateControlPlane(ctx, ok.URL)
	if err != nil {
		t.Fatal(err)
	}
	if undo == nil {
		t.Fatal("expected undo")
	}
	id, _ := a.Store.Load(ctx)
	want, _ := controlplane.ValidateBaseURL(ok.URL)
	if id.Server != want {
		t.Fatalf("server=%s want %s", id.Server, want)
	}
	if a.Clients.Live() == oldClient {
		t.Fatal("expected swap")
	}
	if err := undo(); err != nil {
		t.Fatal(err)
	}
	id, _ = a.Store.Load(ctx)
	if id.Server != "http://192.0.2.1:8010" {
		t.Fatalf("revert server=%s", id.Server)
	}
	if a.Clients.Live() != oldClient {
		t.Fatal("revert did not restore client")
	}
}

// F-002: an http:// target is refused before any probe; the agent keeps its server.
func TestMigrateRefusesHTTPTarget(t *testing.T) {
	plain, hits := statusServer(t, false)
	a, oldClient := enrolledApp(t, "https://192.0.2.1:8443", "")
	ctx := context.Background()
	undo, err := a.MigrateControlPlane(ctx, plain.URL)
	if err == nil || undo != nil {
		t.Fatalf("http:// retarget accepted (err=%v)", err)
	}
	if *hits != 0 {
		t.Fatalf("http:// target was probed with the device token (%d requests)", *hits)
	}
	id, _ := a.Store.Load(ctx)
	if id.Server != "https://192.0.2.1:8443" || a.Clients.Live() != oldClient {
		t.Fatalf("server or client changed: %s", id.Server)
	}
}

// Without the bundle CA the probe would trust the system roots, so any public https host could
// take the control plane: the retarget is refused instead.
func TestMigrateRefusesWithoutCAFile(t *testing.T) {
	ok, hits := statusServer(t, true)
	a, _ := enrolledApp(t, "http://192.0.2.1:8010", "")
	_, err := a.MigrateControlPlane(context.Background(), ok.URL)
	if err == nil || !strings.Contains(err.Error(), "no CA") {
		t.Fatalf("want refusal without a CA file, got %v", err)
	}
	if *hits != 0 {
		t.Fatalf("probe sent without a CA file (%d)", *hits)
	}
}
