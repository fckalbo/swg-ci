package dlp

import (
	"context"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/activity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp/channels"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// W7 AS-6, F-1: StopSensors is safe when the sensors never started or already stopped, and after
// it nothing is recorded for DLP, also from the tray's forwarded events (the policy reads off).
func TestStopSensorsIsSafeWhenAlreadyStopped(t *testing.T) {
	e := NewEngine(nil, nil)
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if err := e.StopSensors(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if e.hub.Running() || e.running {
		t.Fatal("stopped engine reports running")
	}
	e.policy = domain.DLPPolicy{Visibility: true}
	if err := e.StopSensors(ctx); err != nil {
		t.Fatal(err)
	}
	if e.policy.Visibility || channels.ChannelEnabled(e.policy, domain.DestClipboard) {
		t.Fatalf("after StopSensors the policy still reads on: %+v", e.policy)
	}
}

// The sensor's file source is one per engine, on the engine's hub (the watchers DLP uses).
func TestActivityFileSourceIsOnePerEngine(t *testing.T) {
	e := NewEngine(nil, nil)
	var src activity.Source = e.ActivityFileSource()
	if src == nil || e.ActivityFileSource() != e.ActivityFileSource() {
		t.Fatal("ActivityFileSource must return the engine's one source")
	}
	if src.Running() {
		t.Fatal("a source the sensor has not started reports running")
	}
}
