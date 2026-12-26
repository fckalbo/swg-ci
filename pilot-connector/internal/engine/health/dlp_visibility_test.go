package health

import (
	"context"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
)

// W7 AS-6, F-1 (design §2.6): a desired dlp.visibility=false reaches StopSensors on the tick it
// arrives. Before, the reconciler only ever called StartSensors, and the watchers ran until the
// service restarted. W10's tests/scripts/test_w10_a29_agent_side_carried.py runs
// TestDLPVisibilityOffStopsSensorsWithinOneTick by name: do not rename it.

// sensorsDLP records the sensor calls, in order, in a log it may share with the policy.
type sensorsDLP struct {
	starts, stops int
	log           *[]string
}

func (d *sensorsDLP) SpoolDepth(context.Context) (int, error)    { return 0, nil }
func (d *sensorsDLP) Flush(context.Context, string) (int, error) { return 0, nil }
func (d *sensorsDLP) StartSensors(context.Context, domain.DLPPolicy) error {
	d.starts++
	if d.log != nil {
		*d.log = append(*d.log, "start")
	}
	return nil
}
func (d *sensorsDLP) StopSensors(context.Context) error {
	d.stops++
	if d.log != nil {
		*d.log = append(*d.log, "stop")
	}
	return nil
}

// orderPolicy is a fakePolicy that writes its ack and heartbeat into the shared log.
type orderPolicy struct {
	fakePolicy
	log *[]string
}

func (p *orderPolicy) AckDesiredState(ctx context.Context, tok string, s domain.TelemetrySummary) error {
	*p.log = append(*p.log, "ack")
	return p.fakePolicy.AckDesiredState(ctx, tok, s)
}

func (p *orderPolicy) Heartbeat(ctx context.Context, tok string, s domain.TelemetrySummary) error {
	*p.log = append(*p.log, "heartbeat")
	return p.fakePolicy.Heartbeat(ctx, tok, s)
}

func visibilityRig(t *testing.T, d *sensorsDLP, pol ports.PolicyClient) *Reconciler {
	t.Helper()
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	b := pintest.New(t, "")
	return &Reconciler{
		Clients:  staticPolicy{pol},
		Identity: &fakeStore{id: ports.Identity{DeviceID: "d", DeviceToken: "t", Server: "https://198.51.100.79:8443"}},
		DLP:      d,
		Pin:      func() (pin.Pin, error) { return b.Pin, nil },
	}
}

func dlpState(version int64, visibility bool) domain.DesiredState {
	return domain.DesiredState{Version: version, DLP: domain.DLPPolicy{Visibility: visibility}}
}

func TestDLPVisibilityOffStopsSensorsWithinOneTick(t *testing.T) {
	d := &sensorsDLP{}
	pol := &fakePolicy{state: dlpState(2, true)}
	r := visibilityRig(t, d, pol)
	ctx := context.Background()

	if err := r.Once(ctx); err != nil {
		t.Fatal(err)
	}
	if d.starts != 1 || d.stops != 0 {
		t.Fatalf("visibility on: starts=%d stops=%d, want 1 and 0", d.starts, d.stops)
	}

	pol.state = dlpState(3, false)
	if err := r.Once(ctx); err != nil {
		t.Fatal(err)
	}
	if d.stops == 0 {
		t.Fatalf("visibility off: StopSensors was not called on the tick that turned it off (starts=%d)", d.starts)
	}
	if d.starts != 1 {
		t.Fatalf("visibility off: StartSensors called again (starts=%d)", d.starts)
	}

	// While it stays off, nothing starts the sensors again (a repeated stop is allowed: it is safe
	// when they are already stopped).
	for i := 0; i < 3; i++ {
		if err := r.Once(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if d.starts != 1 {
		t.Fatalf("visibility still off: StartSensors called again (starts=%d)", d.starts)
	}

	// On again: started on that tick.
	pol.state = dlpState(4, true)
	if err := r.Once(ctx); err != nil {
		t.Fatal(err)
	}
	if d.starts != 2 {
		t.Fatalf("visibility back on: starts=%d, want 2", d.starts)
	}
}

// The stop sits where the start is: after the tick's ack and heartbeat, so the first-tick revert,
// the ack and the heartbeat order are what they were (frozen baseline).
func TestDLPStopComesAfterTheAckAndTheHeartbeat(t *testing.T) {
	var log []string
	d := &sensorsDLP{log: &log}
	pol := &orderPolicy{fakePolicy: fakePolicy{state: dlpState(2, true)}, log: &log}
	r := visibilityRig(t, d, pol)
	ctx := context.Background()
	if err := r.Once(ctx); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(log, ","); got != "ack,heartbeat,start" {
		t.Fatalf("visibility on: order %q, want ack,heartbeat,start", got)
	}
	log = log[:0]
	pol.state = dlpState(3, false)
	if err := r.Once(ctx); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(log, ","); got != "ack,heartbeat,stop" {
		t.Fatalf("visibility off: order %q, want ack,heartbeat,stop", got)
	}
}

// An unauthenticated answer cannot turn the sensors off: the last authenticated DLP section stays
// in force (F-002), so a forged visibility=false over plain HTTP stops nothing.
func TestUnauthenticatedVisibilityOffStopsNothing(t *testing.T) {
	d := &sensorsDLP{}
	pol := &fakePolicy{state: dlpState(2, true)}
	r := visibilityRig(t, d, pol)
	ctx := context.Background()
	if err := r.Once(ctx); err != nil {
		t.Fatal(err)
	}
	pol.plain = true
	pol.state = dlpState(3, false)
	if err := r.Once(ctx); err != nil {
		t.Fatal(err)
	}
	if d.stops != 0 || d.starts != 2 {
		t.Fatalf("a plain-HTTP visibility=false: starts=%d stops=%d, want 2 and 0", d.starts, d.stops)
	}
}
