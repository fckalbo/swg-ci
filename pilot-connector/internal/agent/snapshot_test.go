package agent

import (
	"testing"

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
