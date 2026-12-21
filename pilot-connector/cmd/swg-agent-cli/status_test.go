package main

import (
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

func TestFormatStatusIgnoresStaleStateJSONHeartbeat(t *testing.T) {
	st := state.File{
		DeviceID:      "d1",
		Server:        "http://192.168.122.79:8010",
		LastHeartbeat: "2026-10-22T00:03:37Z",
	}
	rs := state.RuntimeStatus{LastHeartbeat: "2026-10-22T20:10:00Z"}
	out := formatStatus(st, ipc.HealthBody{}, false, rs, "")
	if strings.Contains(out, "2026-10-22T00:03:37Z") {
		t.Fatalf("must not print stale state.json last_heartbeat:\n%s", out)
	}
	if !strings.Contains(out, "2026-10-22T20:10:00Z") {
		t.Fatalf("want runtime-status heartbeat:\n%s", out)
	}
	if !strings.Contains(out, "heartbeat_source: runtime-status") {
		t.Fatalf("want runtime-status source:\n%s", out)
	}
}

func TestFormatStatusPrefersPipe(t *testing.T) {
	st := state.File{DeviceID: "d1", Server: "http://x", LastHeartbeat: "2026-10-22T00:03:37Z"}
	rs := state.RuntimeStatus{LastHeartbeat: "2026-10-22T20:00:00Z"}
	out := formatStatus(st, ipc.HealthBody{
		LastHeartbeat: "2026-10-22T20:12:00Z",
		BrowserOK:     true,
		ProxyOK:       true,
		CAOK:          true,
	}, true, rs, "")
	if strings.Contains(out, "2026-10-22T00:03:37Z") || strings.Contains(out, "2026-10-22T20:00:00Z") {
		t.Fatalf("pipe must win over stale files:\n%s", out)
	}
	if !strings.Contains(out, "heartbeat_source: pipe") {
		t.Fatalf("want pipe source:\n%s", out)
	}
	if !strings.Contains(out, "browser_ok: true") {
		t.Fatalf("want pipe browser_ok:\n%s", out)
	}
}

// AG-01: status shows how many DLP spool records are held in quarantine.
func TestFormatStatusShowsDLPQuarantine(t *testing.T) {
	out := formatStatus(state.File{DeviceID: "d1"}, ipc.HealthBody{DLPSpoolDepth: 2, DLPSpoolQuarantined: 1, DLPSpoolQuarantineDropped: 4}, true, state.RuntimeStatus{}, "")
	if !strings.Contains(out, "dlp_spool_depth: 2\n") || !strings.Contains(out, "dlp_spool_quarantined: 1\n") ||
		!strings.Contains(out, "dlp_spool_quarantine_dropped: 4\n") {
		t.Fatalf("status must show the DLP spool and quarantine counts:\n%s", out)
	}
}
