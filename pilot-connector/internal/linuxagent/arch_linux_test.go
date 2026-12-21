//go:build linux

package linuxagent

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"sync"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/controlplane"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// W7-LINUX L7 round 2 (row 17, arm64): the appliance offers the agent's own update for the PC's
// architecture, so the Linux service says which one it is (GOARCH) in every desired-state ack.
// Without it the appliance offers nothing (it never guesses amd64).
func TestAckReportsThisPCsArchitecture(t *testing.T) {
	var mu sync.Mutex
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		if r.URL.Path == "/pilot/desired-state/ack" {
			mu.Lock()
			_ = json.Unmarshal(raw, &got)
			mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	}))
	defer srv.Close()
	c, err := controlplane.New(srv.URL, "")
	if err != nil {
		t.Fatal(err)
	}
	g := withChannelStatus(getter{c}, func() domain.DesiredState { return domain.DesiredState{} })
	sum := domain.TelemetrySummary{AppliedVersion: 7, ProxyOK: true, Refused: []string{"network:unsupported_os"}}
	if err := g.Get().AckDesiredState(context.Background(), "tok", sum); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if got["arch"] != runtime.GOARCH {
		t.Fatalf("the ack must carry arch=%q, got %v", runtime.GOARCH, got["arch"])
	}
	if got["applied_version"] != float64(7) || got["proxy_ok"] != true {
		t.Fatalf("the rest of the ack must be unchanged: %v", got)
	}
	if refused, _ := got["refused"].([]any); len(refused) == 0 || refused[0] != "network:unsupported_os" {
		t.Fatalf("the refused codes must still be sent: %v", got["refused"])
	}
}
