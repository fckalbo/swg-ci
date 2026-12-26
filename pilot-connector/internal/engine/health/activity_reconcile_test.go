package health

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
)

// W7 AS-4: how the reconciler drives the activity sensor (design §3.7 rules, §3.9; AG-T14, AG-T15).

type fakeSensor struct {
	applied  []json.RawMessage
	authOK   []bool
	flushes  int
	tokens   []string
	flushErr error
	report   domain.ActivityReport
}

func (f *fakeSensor) Apply(ctx context.Context, raw json.RawMessage, authenticated bool) domain.ActivityReport {
	f.applied = append(f.applied, raw)
	f.authOK = append(f.authOK, authenticated)
	return f.report
}

func (f *fakeSensor) Flush(ctx context.Context, post ports.ActivityPoster, token string) error {
	f.flushes++
	f.tokens = append(f.tokens, token)
	return f.flushErr
}

// activityPolicy is a fakePolicy that can also post activity batches.
type activityPolicy struct {
	fakePolicy
	fetchErr error
}

func (p *activityPolicy) FetchDesiredState(ctx context.Context, token string) (domain.DesiredState, error) {
	if p.fetchErr != nil {
		return domain.DesiredState{}, p.fetchErr
	}
	return p.fakePolicy.FetchDesiredState(ctx, token)
}

func (p *activityPolicy) PostActivityEvents(ctx context.Context, token string, b domain.ActivityBatch) (domain.ActivityAnswer, error) {
	return domain.ActivityAnswer{Accepted: len(b.Events)}, nil
}

var onBlock = json.RawMessage(`{"v":1,"on":true,"users":[{"sid":"S-1-5-21-1-2-3-1105","account":"EXAMPLE\\user.one"}],"kinds":["program_start"],"retention_days":30,"notice":{"version":1,"contact":"x","lang":"en"},"changed_at":"2027-01-12T08:00:00.000Z"}`)

func activityRig(t *testing.T, pol ports.PolicyClient, s *fakeSensor, b pintest.Bundle) (*Reconciler, *fakeHealth) {
	t.Helper()
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	health := &fakeHealth{}
	return &Reconciler{
		Clients:  staticPolicy{pol},
		Identity: &fakeStore{id: ports.Identity{DeviceID: "d", DeviceToken: "t", Server: "https://198.51.100.79:8443"}},
		Health:   health,
		Activity: s,
		Pin:      func() (pin.Pin, error) { return b.Pin, nil },
	}, health
}

// Without a sensor (or with it off) the heartbeat says activity_state=off and nothing else.
func TestActivityStateIsOffWithoutTheSensor(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	b := pintest.New(t, "")
	pol := &fakePolicy{state: domain.DesiredState{Version: 1, Activity: onBlock}}
	health := &fakeHealth{}
	r := &Reconciler{
		Clients:  staticPolicy{pol},
		Identity: &fakeStore{id: ports.Identity{DeviceToken: "t", Server: "https://198.51.100.79:8443"}},
		Health:   health,
		Pin:      func() (pin.Pin, error) { return b.Pin, nil },
	}
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if pol.last.ActivityState != domain.ActivityOff || pol.last.SessionUsers != nil || pol.last.ActivitySensor != nil {
		t.Fatalf("heartbeat %q %v %v", pol.last.ActivityState, pol.last.SessionUsers, pol.last.ActivitySensor)
	}
	raw, _ := json.Marshal(pol.last)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	if m["activity_state"] != "off" {
		t.Fatalf("activity_state must always be sent: %s", raw)
	}
	if _, ok := m["session_users"]; ok {
		t.Fatalf("session_users sent with the sensor off: %s", raw)
	}
}

// The sensor's report reaches the ack, the heartbeat and the tray.
func TestActivityReportReachesTheHeartbeat(t *testing.T) {
	b := pintest.New(t, "")
	s := &fakeSensor{report: domain.ActivityReport{
		State:        domain.ActivityCollecting,
		SessionUsers: []domain.SessionUser{{SID: "S-1-5-21-1-2-3-1105", Account: `EXAMPLE\user.one`, SessionID: 2}},
		Sensor:       &domain.ActivitySensor{SourceRestarts: 1},
	}}
	pol := &activityPolicy{fakePolicy: fakePolicy{state: domain.DesiredState{Version: 1, Activity: onBlock}}}
	r, health := activityRig(t, pol, s, b)
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, sum := range []domain.TelemetrySummary{pol.last, health.last} {
		if sum.ActivityState != domain.ActivityCollecting || len(sum.SessionUsers) != 1 || sum.ActivitySensor.SourceRestarts != 1 {
			t.Fatalf("summary %+v", sum)
		}
	}
	if len(s.applied) != 1 || string(s.applied[0]) != string(onBlock) || !s.authOK[0] {
		t.Fatalf("applied %q auth %v", s.applied, s.authOK)
	}
}

// AG-T14: the flush runs after a good ack and heartbeat only, with the device token.
func TestActivityFlushRunsOnlyAfterAGoodReport(t *testing.T) {
	b := pintest.New(t, "")
	s := &fakeSensor{report: domain.ActivityReport{State: domain.ActivityCollecting}}
	pol := &activityPolicy{fakePolicy: fakePolicy{state: domain.DesiredState{Version: 1, Activity: onBlock}, ackErr: errors.New("ack down")}}
	r, _ := activityRig(t, pol, s, b)
	_ = r.Once(context.Background())
	if s.flushes != 0 {
		t.Fatal("flushed after a failed ack")
	}
	pol.ackErr = nil
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s.flushes != 1 || s.tokens[0] != "t" {
		t.Fatalf("flushes %d tokens %v", s.flushes, s.tokens)
	}
}

// AG-T14 and §3.9 "First-tick revert": a flush that fails changes nothing in the revert state.
func TestActivityFlushFailureLeavesRevertStateUnchanged(t *testing.T) {
	b := pintest.New(t, "")
	s := &fakeSensor{report: domain.ActivityReport{State: domain.ActivityCollecting}, flushErr: errors.New("HTTP 500")}
	pol := &activityPolicy{fakePolicy: fakePolicy{state: domain.DesiredState{Version: 1, Activity: onBlock}}}
	r, health := activityRig(t, pol, s, b)
	reverted := false
	r.MigrateControlPlane = func(ctx context.Context, newURL string) (func() error, error) {
		return func() error { reverted = true; return nil }, nil
	}
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s.flushes != 1 || reverted || r.planeRejected || health.last.ControlPlaneURLRejected {
		t.Fatalf("flushes=%d reverted=%v rejected=%v", s.flushes, reverted, r.planeRejected)
	}
}

// §3.9 "Control-plane URL migration" and "First-tick revert": the tick that swaps the control-plane
// URL never flushes, whether its report succeeds or fails; a failed report still reverts.
func TestActivityFlushSkipsTheSwapTick(t *testing.T) {
	for _, ackFails := range []bool{false, true} {
		b := pintest.New(t, "")
		s := &fakeSensor{report: domain.ActivityReport{State: domain.ActivityCollecting}}
		st := signedRetargetState("https://192.0.2.9:8443", b)
		st.Activity = onBlock
		pol := &activityPolicy{fakePolicy: fakePolicy{state: st}}
		if ackFails {
			pol.ackErr = context.DeadlineExceeded
		}
		r, _ := activityRig(t, pol, s, b)
		reverted := false
		r.MigrateControlPlane = func(ctx context.Context, newURL string) (func() error, error) {
			return func() error { reverted = true; return nil }, nil
		}
		_ = r.Once(context.Background())
		if s.flushes != 0 {
			t.Fatalf("ackFails=%v: the swap tick flushed", ackFails)
		}
		if reverted != ackFails {
			t.Fatalf("ackFails=%v: reverted=%v", ackFails, reverted)
		}
	}
}

// AG-T15 and design §3.8: an answer that did not arrive over the pinned HTTPS channel cannot turn
// the sensor on; it reads off, is refused as activity:<why>, and nothing is flushed.
func TestUnauthenticatedActivityReadsOffAndIsRefused(t *testing.T) {
	b := pintest.New(t, "")
	s := &fakeSensor{report: domain.ActivityReport{State: domain.ActivityOff}}
	pol := &activityPolicy{fakePolicy: fakePolicy{state: domain.DesiredState{Version: 1, Activity: onBlock}, plain: true}}
	r, health := activityRig(t, pol, s, b)
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(s.applied) != 1 || s.applied[0] != nil || s.authOK[0] {
		t.Fatalf("the sensor got %q auth=%v, want nothing, unauthenticated", s.applied, s.authOK)
	}
	if s.flushes != 0 {
		t.Fatal("flushed over an unauthenticated channel")
	}
	found := false
	for _, c := range health.last.Refused {
		found = found || c == "activity:unauthenticated"
	}
	if !found {
		t.Fatalf("refused %v lacks activity:unauthenticated", health.last.Refused)
	}
}

// An unauthenticated answer that carries no activity, or activity off, is not reported as refused.
func TestUnauthenticatedOffActivityIsNotRefused(t *testing.T) {
	b := pintest.New(t, "")
	for _, act := range []json.RawMessage{nil, json.RawMessage(`{"v":1,"on":false}`)} {
		s := &fakeSensor{report: domain.ActivityReport{State: domain.ActivityOff}}
		pol := &activityPolicy{fakePolicy: fakePolicy{state: domain.DesiredState{Version: 1, Activity: act}, plain: true}}
		r, health := activityRig(t, pol, s, b)
		_ = r.Once(context.Background())
		for _, c := range health.last.Refused {
			if c == "activity:unauthenticated" {
				t.Fatalf("activity %s reported as refused", act)
			}
		}
	}
}

// A policy client that cannot post activity (an older client) is never flushed through.
func TestNoFlushWithoutAnActivityClient(t *testing.T) {
	b := pintest.New(t, "")
	s := &fakeSensor{report: domain.ActivityReport{State: domain.ActivityCollecting}}
	pol := &fakePolicy{state: domain.DesiredState{Version: 1, Activity: onBlock}}
	r, _ := activityRig(t, pol, s, b)
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s.flushes != 0 {
		t.Fatal("flushed through a client that has no activity route")
	}
}

// CTO ruling (AS-4 §6.3): an unauthenticated answer is never acted on. After an authenticated
// answer turned the sensor on, a forged off over plain HTTP reaches the sensor as nothing new: the
// last authenticated block, marked not authenticated (so the sensor's expiry runs), refused as
// activity:unauthenticated, and nothing is flushed on that tick.
func TestUnauthenticatedAnswerKeepsTheLastAuthenticatedBlock(t *testing.T) {
	b := pintest.New(t, "")
	s := &fakeSensor{report: domain.ActivityReport{State: domain.ActivityCollecting}}
	pol := &activityPolicy{fakePolicy: fakePolicy{state: domain.DesiredState{Version: 1, Activity: onBlock}}}
	r, health := activityRig(t, pol, s, b)
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	pol.plain = true
	pol.state = domain.DesiredState{Version: 2, Activity: json.RawMessage(`{"v":1,"on":false}`)}
	flushes := s.flushes
	_ = r.Once(context.Background())
	if len(s.applied) != 2 || !s.authOK[0] || s.authOK[1] || string(s.applied[1]) != string(onBlock) {
		t.Fatalf("second tick: the sensor got %q auth=%v, want the last authenticated block, unauthenticated", s.applied[1], s.authOK)
	}
	if s.flushes != flushes {
		t.Fatal("flushed on the unauthenticated tick")
	}
	found := false
	for _, c := range health.last.Refused {
		found = found || c == "activity:unauthenticated"
	}
	if !found {
		t.Fatalf("refused %v lacks activity:unauthenticated for a forged off", health.last.Refused)
	}
}

// An offline tick (the fetch failed) is not an authenticated answer either: the sensor's expiry
// clock is not reset by it, and nothing is flushed.
func TestAnOfflineTickIsNotAuthenticated(t *testing.T) {
	b := pintest.New(t, "")
	s := &fakeSensor{report: domain.ActivityReport{State: domain.ActivityCollecting}}
	pol := &activityPolicy{fakePolicy: fakePolicy{state: domain.DesiredState{Version: 1, Activity: onBlock}}}
	r, _ := activityRig(t, pol, s, b)
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	pol.fetchErr = errors.New("appliance unreachable")
	flushes := s.flushes
	_ = r.Once(context.Background())
	if len(s.applied) != 2 || s.authOK[1] || string(s.applied[1]) != string(onBlock) {
		t.Fatalf("offline tick: the sensor got %q auth=%v", s.applied, s.authOK)
	}
	if s.flushes != flushes {
		t.Fatal("flushed on an offline tick")
	}
}
