package health

import (
	"context"
	"encoding/json"
	"sync"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
)

// spoolDLP is a DLP engine stand-in that holds quarantined records and records spool migrations.
type spoolDLP struct {
	mu          sync.Mutex
	quarantined int
	dropped     int
	events      []string // "migrate:<token>" / "refresh:<token>" in call order
}

func (d *spoolDLP) SpoolDepth(context.Context) (int, error)              { return 0, nil }
func (d *spoolDLP) Flush(context.Context, string) (int, error)           { return 0, nil }
func (d *spoolDLP) StartSensors(context.Context, domain.DLPPolicy) error { return nil }
func (d *spoolDLP) StopSensors(context.Context) error                    { return nil }
func (d *spoolDLP) QuarantinedCount(context.Context) (int, error)        { return d.quarantined, nil }
func (d *spoolDLP) QuarantineDroppedCount(context.Context) (int, error)  { return d.dropped, nil }
func (d *spoolDLP) MigrateSpool(token string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.events = append(d.events, "migrate:"+token)
	return nil
}

type orderedRefreshPolicy struct {
	fakePolicy
	dlp *spoolDLP
}

func (p *orderedRefreshPolicy) RefreshDeviceToken(_ context.Context, tok string) (string, error) {
	p.dlp.mu.Lock()
	p.dlp.events = append(p.dlp.events, "refresh:"+tok)
	p.dlp.mu.Unlock()
	return "tok-new", nil
}

// AG-01: records the agent cannot open are kept in quarantine; the ack and the heartbeat say how
// many, so the console can show that events exist that never reached it.
func TestReconcileReportsQuarantinedDLPRecords(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	pol := &fakePolicy{state: domain.DesiredState{Version: 3}}
	r := &Reconciler{
		Clients:  staticPolicy{pol},
		Identity: &fakeStore{id: ports.Identity{DeviceID: "d", DeviceToken: "t", Server: "https://192.0.2.1:8443"}},
		DLP:      &spoolDLP{quarantined: 2},
	}
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(pol.last)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	if got, _ := m["dlp_spool_quarantined"].(float64); got != 2 {
		t.Fatalf("report must carry dlp_spool_quarantined=2, got %s", raw)
	}
}

// AG-01 migration: a spool written under the token-derived key is migrated with the old token
// before reconcile renews the token, while the old token is still known.
func TestReconcileMigratesDLPSpoolBeforeTokenRefresh(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	t.Setenv("PILOT_FORCE_TOKEN_REFRESH", "1")
	d := &spoolDLP{}
	pol := &orderedRefreshPolicy{fakePolicy: fakePolicy{state: domain.DesiredState{Version: 3}}, dlp: d}
	r := &Reconciler{
		Clients:  staticPolicy{pol},
		Identity: &fakeStore{id: ports.Identity{DeviceID: "d", DeviceToken: "tok-old", Server: "https://192.0.2.1:8443"}},
		DLP:      d,
	}
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.events) < 2 || d.events[0] != "migrate:tok-old" || d.events[1] != "refresh:tok-old" {
		t.Fatalf("want the spool migrated with the old token before the refresh, got %v", d.events)
	}
}

// Round 2: records dropped from the full quarantine are counted and reported next to it.
func TestReconcileReportsQuarantineDrops(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	pol := &fakePolicy{state: domain.DesiredState{Version: 3}}
	r := &Reconciler{
		Clients:  staticPolicy{pol},
		Identity: &fakeStore{id: ports.Identity{DeviceID: "d", DeviceToken: "t", Server: "https://192.0.2.1:8443"}},
		DLP:      &spoolDLP{quarantined: 1, dropped: 7},
	}
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(pol.last)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	if got, _ := m["dlp_spool_quarantine_dropped"].(float64); got != 7 {
		t.Fatalf("report must carry dlp_spool_quarantine_dropped=7, got %s", raw)
	}
}
