package agent

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskusage"
)

func TestDiskUsageRoute(t *testing.T) {
	f := newFixture(t, "")
	if code, out := f.do(t, http.MethodGet, "/v1/disk/usage", ""); code != http.StatusServiceUnavailable {
		t.Fatalf("no collector: %d %v", code, out)
	}
	f.srv.cfg.DiskUsage = func() diskusage.Report {
		return diskusage.Report{
			Source: "host", Alert: "warn", AlertVolume: "/var", UsedPercent: 84,
			Volumes:    []diskusage.Volume{{Name: "var", Mount: "/var", UsedPercent: 84, Alert: "warn"}},
			ByCategory: map[string]int64{"images": 7},
		}
	}
	code, out := f.do(t, http.MethodGet, "/v1/disk/usage", "")
	if code != 200 || out["source"] != "host" || out["alert_volume"] != "/var" || out["used_percent"] != float64(84) {
		t.Fatalf("usage: %d %v", code, out)
	}
	vols, _ := out["volumes"].([]any)
	if len(vols) != 1 || vols[0].(map[string]any)["mount"] != "/var" {
		t.Fatalf("volumes: %v", out["volumes"])
	}
	if g := out["grow"].(map[string]any); g["running"] != false {
		t.Fatalf("grow: %v", g)
	}
	// Token still required.
	req := httptest.NewRequest(http.MethodGet, "/v1/disk/usage", nil)
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", rec.Code)
	}
}

func TestGrowRootRunsInBackgroundOneAtATime(t *testing.T) {
	f := newFixture(t, "")
	if code, _ := f.do(t, http.MethodPost, "/v1/priv/grow-root", ""); code != http.StatusServiceUnavailable {
		t.Fatalf("no grow func: %d", code)
	}
	f.srv.cfg.DiskUsage = func() diskusage.Report { return diskusage.Report{Source: "host"} }
	block := make(chan struct{})
	calls := 0
	f.srv.cfg.GrowRoot = func() error { calls++; <-block; return errors.New("lvextend: no free extents") }
	code, out := f.do(t, http.MethodPost, "/v1/priv/grow-root", "")
	if code != http.StatusAccepted || out["running"] != true {
		t.Fatalf("start: %d %v", code, out)
	}
	code, out = f.do(t, http.MethodPost, "/v1/priv/grow-root", "")
	if code != http.StatusConflict || out["detail"] != msgGrowBusy {
		t.Fatalf("second: %d %v", code, out)
	}
	if _, u := f.do(t, http.MethodGet, "/v1/disk/usage", ""); u["grow"].(map[string]any)["running"] != true {
		t.Fatalf("running state: %v", u["grow"])
	}
	close(block)
	deadline := time.Now().Add(2 * time.Second)
	for {
		f.srv.mu.Lock()
		running := f.srv.growRunning
		f.srv.mu.Unlock()
		if !running {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("grow did not finish")
		}
		time.Sleep(5 * time.Millisecond)
	}
	_, u := f.do(t, http.MethodGet, "/v1/disk/usage", "")
	g := u["grow"].(map[string]any)
	if g["running"] != false || g["error"] != "lvextend: no free extents" || g["finished_at"] == nil {
		t.Fatalf("finished state: %v", g)
	}
	if calls != 1 {
		t.Fatalf("GrowRoot calls = %d", calls)
	}
}

func TestGrowRootIsAMutation(t *testing.T) {
	f := newFixture(t, "")
	f.srv.cfg.GrowRoot = func() error { return nil }
	req := httptest.NewRequest(http.MethodGet, "/v1/priv/grow-root", nil)
	req.Header.Set(TokenHeader, testToken)
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET grow-root: %d, want 405", rec.Code)
	}
}
