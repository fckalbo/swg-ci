package agent

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

func TestFormatLastHeartbeat(t *testing.T) {
	if FormatLastHeartbeat("") != "never" {
		t.Fatal("empty heartbeat")
	}
}

func TestRefreshNotEnrolled(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PILOT_STATE_DIR", dir)
	snap := Refresh()
	if snap.Enrolled {
		t.Fatalf("expected not enrolled: %+v", snap)
	}
	if snap.Overall != HealthError {
		t.Fatalf("expected error health: %+v", snap)
	}
}

func TestRefreshWithStateOnly(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PILOT_STATE_DIR", dir)
	_ = state.Save(state.File{
		DeviceID:    "d1",
		DeviceToken: "tok",
		Server:      "http://127.0.0.1:9", // unreachable
	})
	snap := Refresh()
	if !snap.Enrolled {
		t.Fatal("should be enrolled")
	}
	if snap.ServerReachable {
		t.Fatal("expected unreachable server")
	}
}

// W5 WIN11 sitting: after W4-Q (F-208) an enrolled PC keeps only the protected token. Refresh (tray,
// diagnostics) and SendHeartbeat read the clear field and reported "Not enrolled".
func TestRefreshAndHeartbeatUseTheProtectedToken(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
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

	var mu sync.Mutex
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.URL.Path+" "+r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	if err := identity.NewStore().Save(context.Background(), ports.Identity{
		DeviceID: "dev-1", DeviceToken: "tok-protected", Server: srv.URL,
	}); err != nil {
		t.Fatal(err)
	}
	if st, _ := state.Load(); st.DeviceToken != "" {
		t.Fatal("precondition: the clear token must be gone (F-208)")
	}

	snap := Refresh()
	if !snap.Enrolled || snap.LastError == "Not enrolled" {
		t.Fatalf("enrolled PC reported as not enrolled: %+v", snap)
	}
	if err := SendHeartbeat(); err != nil {
		t.Fatalf("SendHeartbeat on an enrolled PC: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	want := map[string]bool{"/pilot/status Bearer tok-protected": false, "/pilot/heartbeat Bearer tok-protected": false}
	for _, g := range got {
		if _, ok := want[g]; ok {
			want[g] = true
		}
	}
	for k, seen := range want {
		if !seen {
			t.Fatalf("missing request %q; got %q", k, got)
		}
	}
}
