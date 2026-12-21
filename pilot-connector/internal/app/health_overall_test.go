package app

import (
	"context"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/config"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	enginedlp "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/telemetry"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// W7-HEALTH-FAKE-OK: the health.get answer (tray, CLI, support scripts) said "overall":"ok"
// whatever the checks found. It must be computed from them.

func healthApp(t *testing.T) *App {
	t.Helper()
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	// The PC is enrolled: a store with no enrolment reads "not_enrolled" before health.Overall
	// (W6F-INSTALL-R3, merged); these tests are about the word of an enrolled agent.
	dpapiStandIn(t)
	store := identity.NewStore()
	if err := store.Save(context.Background(), ports.Identity{DeviceID: "dev-1", DeviceToken: "tok", Server: "https://192.0.2.9:8443"}); err != nil {
		t.Fatal(err)
	}
	return &App{
		Cfg:    config.Config{ReconcileEvery: 45 * time.Second},
		Store:  store,
		DLP:    enginedlp.NewEngine(store, nil),
		Health: telemetry.NewHealthBus(),
	}
}

func allOK() domain.TelemetrySummary {
	return domain.TelemetrySummary{AppliedVersion: 4, ProxyOK: true, CAOK: true, DNSOK: true, BrowserOK: true}
}

func heartbeatAt(t *testing.T, at time.Time) {
	t.Helper()
	if err := state.WriteRuntimeStatus(state.RuntimeStatus{LastHeartbeat: at.UTC().Format(time.RFC3339)}); err != nil {
		t.Fatal(err)
	}
}

func TestHealthOverallIsUnknownBeforeTheFirstCheck(t *testing.T) {
	a := healthApp(t)
	heartbeatAt(t, time.Now()) // a heartbeat from before this run of the service says nothing about now
	if got := a.healthBody().Overall; got != "unknown" {
		t.Fatalf("no check has run in this service run: overall=%q, want unknown", got)
	}
}

func TestHealthOverallIsOKWhenEveryCheckPassesAndTheHeartbeatIsFresh(t *testing.T) {
	a := healthApp(t)
	a.Health.Publish(allOK())
	heartbeatAt(t, time.Now().Add(-30*time.Second))
	if got := a.healthBody().Overall; got != "ok" {
		t.Fatalf("overall=%q, want ok", got)
	}
}

func TestHealthOverallIsDegradedWhenACheckFails(t *testing.T) {
	for name, mutate := range map[string]func(*domain.TelemetrySummary){
		"proxy":   func(s *domain.TelemetrySummary) { s.ProxyOK = false },
		"ca":      func(s *domain.TelemetrySummary) { s.CAOK = false },
		"dns":     func(s *domain.TelemetrySummary) { s.DNSOK = false },
		"browser": func(s *domain.TelemetrySummary) { s.BrowserOK = false },
	} {
		t.Run(name, func(t *testing.T) {
			a := healthApp(t)
			s := allOK()
			mutate(&s)
			a.Health.Publish(s)
			heartbeatAt(t, time.Now())
			if got := a.healthBody().Overall; got != "degraded" {
				t.Fatalf("%s not ok: overall=%q, want degraded", name, got)
			}
		})
	}
}

func TestHealthOverallIsStaleWithoutARecentHeartbeat(t *testing.T) {
	a := healthApp(t)
	a.Health.Publish(allOK())
	heartbeatAt(t, time.Now().Add(-1*time.Hour))
	if got := a.healthBody().Overall; got != "stale" {
		t.Fatalf("last heartbeat an hour ago: overall=%q, want stale", got)
	}
}

func TestHealthOverallIsStaleWhenNoHeartbeatWasEverAccepted(t *testing.T) {
	a := healthApp(t)
	a.Health.Publish(allOK())
	if got := a.healthBody().Overall; got != "stale" {
		t.Fatalf("no heartbeat ever accepted: overall=%q, want stale", got)
	}
}
