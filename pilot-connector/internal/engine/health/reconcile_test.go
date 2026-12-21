package health

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/trust"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
)

func signedRetargetState(url string, b pintest.Bundle) domain.DesiredState {
	return domain.DesiredState{
		Version:                  1,
		ControlPlaneURL:          url,
		ControlPlaneURLSignature: pintest.SignControlPlaneURL(b.Key, url),
	}
}

type fakePolicy struct {
	state  domain.DesiredState
	last   domain.TelemetrySummary
	ackErr error
	// plain: the answers come over plain HTTP, not the pinned HTTPS control channel.
	plain bool
}

func (f *fakePolicy) PinnedChannel() bool { return !f.plain }

func (f *fakePolicy) FetchDesiredState(ctx context.Context, deviceToken string) (domain.DesiredState, error) {
	return f.state, nil
}
func (f *fakePolicy) AckDesiredState(ctx context.Context, deviceToken string, summary domain.TelemetrySummary) error {
	f.last = summary
	if f.ackErr != nil {
		return f.ackErr
	}
	return nil
}
func (f *fakePolicy) Heartbeat(ctx context.Context, deviceToken string, summary domain.TelemetrySummary) error {
	f.last = summary
	return nil
}
func (f *fakePolicy) PostDLPEvents(ctx context.Context, deviceToken string, events []domain.DLPEvent) (int, error) {
	return 0, nil
}
func (f *fakePolicy) PostDLPEventsFull(ctx context.Context, deviceToken string, events []domain.DLPEvent) (domain.DLPEventsResponse, error) {
	return domain.DLPEventsResponse{}, nil
}
func (f *fakePolicy) PostDLPJustify(ctx context.Context, deviceToken, correlationID, justification string) error {
	return nil
}
func (f *fakePolicy) PostDLPDecisionOutcomes(ctx context.Context, deviceToken string, outcomes []domain.DLPDecisionOutcome) error {
	return nil
}

type fakeStore struct{ id ports.Identity }

func (f *fakeStore) Load(ctx context.Context) (ports.Identity, error) { return f.id, nil }
func (f *fakeStore) Save(ctx context.Context, id ports.Identity) error {
	f.id = id
	return nil
}
func (f *fakeStore) Clear(ctx context.Context) error { return nil }
func (f *fakeStore) SetServer(ctx context.Context, url string) error {
	f.id.Server = url
	return nil
}

type staticPolicy struct{ p ports.PolicyClient }

func (s staticPolicy) Get() ports.PolicyClient { return s.p }

type fakeNet struct {
	mode, pac string
	applied   bool
}

func (f *fakeNet) Observe(ctx context.Context) (string, string, error) { return f.mode, f.pac, nil }
func (f *fakeNet) Apply(ctx context.Context, net domain.NetworkPolicy) error {
	f.applied = true
	f.mode = net.ProxyMode
	if net.ProxyMode == "direct" {
		f.pac = ""
	} else {
		f.pac = net.PACURL
	}
	return nil
}

func TestReconcileAppliesProxyOnDrift(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	net := &fakeNet{mode: "direct"}
	r := &Reconciler{
		Clients: staticPolicy{&fakePolicy{state: domain.DesiredState{
			Version: 2,
			Network: domain.NetworkPolicy{ProxyMode: "pac", PACURL: "file:///p.pac"},
		}}},
		Identity: &fakeStore{id: ports.Identity{DeviceToken: "t", Server: "http://x"}},
		Network:  net,
	}
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !net.applied {
		t.Fatal("expected proxy apply")
	}
}

func TestReconcileDirectStripsPAC(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	net := &fakeNet{mode: "pac", pac: "file:///p.pac"}
	health := &fakeHealth{}
	r := &Reconciler{
		Clients: staticPolicy{&fakePolicy{state: domain.DesiredState{
			Version: 2,
			Network: domain.NetworkPolicy{ProxyMode: "direct", GatewayHost: "192.168.122.79", HTTPPort: 80},
		}}},
		Identity: &fakeStore{id: ports.Identity{DeviceToken: "t", Server: "http://x"}},
		Network:  net,
		Health:   health,
	}
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !net.applied || net.mode != "direct" || net.pac != "" {
		t.Fatalf("expected direct with empty PAC, got %+v", net)
	}
	if !health.last.ProxyOK {
		t.Fatalf("proxy_ok want true, got %+v", health.last)
	}
}

func TestReconcileDirectRemovesLeftoverPACFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PILOT_STATE_DIR", dir)
	pacPath := filepath.Join(dir, "proxy.pac")
	if err := os.WriteFile(pacPath, []byte("leftover"), 0o644); err != nil {
		t.Fatal(err)
	}
	r := &Reconciler{
		Clients: staticPolicy{&fakePolicy{state: domain.DesiredState{
			Version: 2,
			Network: domain.NetworkPolicy{ProxyMode: "direct", GatewayHost: "192.168.122.79", HTTPPort: 80},
		}}},
		Identity: &fakeStore{id: ports.Identity{DeviceToken: "t", Server: "http://x"}},
		Network:  &fakeNet{mode: "direct"},
	}
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(pacPath); !os.IsNotExist(err) {
		t.Fatalf("leftover PAC still present: %v", err)
	}
}

type fakeBrowser struct {
	ok bool
}

func (f *fakeBrowser) Observe(ctx context.Context) (bool, error) { return f.ok, nil }
func (f *fakeBrowser) Apply(ctx context.Context, browser domain.BrowserPolicy) error {
	f.ok = true
	return nil
}

type fakeHealth struct {
	last domain.TelemetrySummary
}

func (f *fakeHealth) Publish(snapshot domain.TelemetrySummary) { f.last = snapshot }

func TestReconcileBrowserOKAfterApply(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	br := &fakeBrowser{ok: false}
	health := &fakeHealth{}
	pol := &fakePolicy{state: domain.DesiredState{
		Version: 3,
		Browser: domain.BrowserPolicy{Chrome: map[string]any{"ProxySettings": "fixed_servers"}},
	}}
	r := &Reconciler{
		Clients:  staticPolicy{pol},
		Identity: &fakeStore{id: ports.Identity{DeviceToken: "t", Server: "http://x"}},
		Browser:  br,
		Health:   health,
	}
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !br.ok {
		t.Fatal("expected browser apply to flip Observe")
	}
	if !health.last.BrowserOK {
		t.Fatalf("published BrowserOK want true after re-observe, got %+v", health.last)
	}
	if !pol.last.BrowserOK {
		t.Fatalf("heartbeat BrowserOK want true after re-observe, got %+v", pol.last)
	}
	if health.last.LastDrift != "" {
		t.Fatalf("expected post-act drift cleared, got %q", health.last.LastDrift)
	}
}

func TestReconcileEmptyControlPlaneNoMigrate(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	migrated := false
	r := &Reconciler{
		Clients:  staticPolicy{&fakePolicy{state: domain.DesiredState{Version: 1}}},
		Identity: &fakeStore{id: ports.Identity{DeviceID: "d", DeviceToken: "t", Server: "http://192.0.2.1:8010"}},
		MigrateControlPlane: func(ctx context.Context, newURL string) (func() error, error) {
			migrated = true
			return nil, nil
		},
	}
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if migrated {
		t.Fatal("empty control_plane_url must not migrate")
	}
}

func TestReconcileEqualControlPlaneNoMigrate(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	migrated := false
	r := &Reconciler{
		Clients: staticPolicy{&fakePolicy{state: domain.DesiredState{
			Version:         1,
			ControlPlaneURL: "http://192.0.2.1:8010/",
		}}},
		Identity: &fakeStore{id: ports.Identity{DeviceID: "d", DeviceToken: "t", Server: "http://192.0.2.1:8010"}},
		MigrateControlPlane: func(ctx context.Context, newURL string) (func() error, error) {
			migrated = true
			return nil, nil
		},
	}
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if migrated {
		t.Fatal("equal control_plane_url must not migrate")
	}
}

func TestReconcileForbiddenControlPlaneURL(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	store := &fakeStore{id: ports.Identity{DeviceID: "d", DeviceToken: "t", Server: "http://192.0.2.1:8010"}}
	pol := &fakePolicy{state: domain.DesiredState{
		Version:         1,
		ControlPlaneURL: "http://192.168.122.78:8010",
	}}
	health := &fakeHealth{}
	migrated := false
	r := &Reconciler{
		Clients:  staticPolicy{pol},
		Identity: store,
		Health:   health,
		MigrateControlPlane: func(ctx context.Context, newURL string) (func() error, error) {
			migrated = true
			return nil, nil
		},
	}
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if migrated {
		t.Fatal("forbidden URL must not call migrate")
	}
	if store.id.Server != "http://192.0.2.1:8010" {
		t.Fatalf("server changed: %s", store.id.Server)
	}
	if !health.last.ControlPlaneURLRejected {
		t.Fatalf("want rejected, got %+v", health.last)
	}
}

func TestReconcileMigrateFailSetsRejected(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	b := pintest.New(t, "")
	store := &fakeStore{id: ports.Identity{DeviceID: "d", DeviceToken: "t", Server: "http://192.0.2.1:8010"}}
	pol := &fakePolicy{state: signedRetargetState("https://192.0.2.9:8443", b)}
	health := &fakeHealth{}
	r := &Reconciler{
		Clients:  staticPolicy{pol},
		Identity: store,
		Health:   health,
		Pin:      func() (pin.Pin, error) { return b.Pin, nil },
		MigrateControlPlane: func(ctx context.Context, newURL string) (func() error, error) {
			return nil, context.DeadlineExceeded
		},
	}
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if store.id.Server != "http://192.0.2.1:8010" {
		t.Fatalf("server changed on reject: %s", store.id.Server)
	}
	if !health.last.ControlPlaneURLRejected || health.last.LastDrift != "control_plane_url_rejected" {
		t.Fatalf("want rejected drift, got %+v", health.last)
	}
}

func TestReconcileMigrateAckFailReverts(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	b := pintest.New(t, "")
	reverted := false
	pol := &fakePolicy{
		state:  signedRetargetState("https://192.0.2.9:8443", b),
		ackErr: context.DeadlineExceeded,
	}
	health := &fakeHealth{}
	r := &Reconciler{
		Clients:  staticPolicy{pol},
		Identity: &fakeStore{id: ports.Identity{DeviceID: "d", DeviceToken: "t", Server: "http://192.0.2.1:8010"}},
		Health:   health,
		Pin:      func() (pin.Pin, error) { return b.Pin, nil },
		MigrateControlPlane: func(ctx context.Context, newURL string) (func() error, error) {
			return func() error { reverted = true; return nil }, nil
		},
	}
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !reverted {
		t.Fatal("expected first-tick ack failure to revert")
	}
	// Frozen baseline: the reverted PC reports the rejection on its next tick.
	if !r.planeRejected || r.lastDrift != "control_plane_url_rejected" {
		t.Fatalf("revert must mark the plane rejected, got rejected=%v drift=%q", r.planeRejected, r.lastDrift)
	}
}

// F-002: a forged :8010 answer cannot move the agent to a plain-HTTP control plane.
func TestReconcileRefusesHTTPRetarget(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	store := &fakeStore{id: ports.Identity{DeviceID: "d", DeviceToken: "t", Server: "http://192.0.2.1:8010"}}
	health := &fakeHealth{}
	migrated := false
	r := &Reconciler{
		Clients: staticPolicy{&fakePolicy{state: domain.DesiredState{
			Version:         1,
			ControlPlaneURL: "http://203.0.113.66:8010",
		}}},
		Identity: store,
		Health:   health,
		MigrateControlPlane: func(ctx context.Context, newURL string) (func() error, error) {
			migrated = true
			return func() error { return nil }, nil
		},
	}
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if migrated {
		t.Fatal("http:// control_plane_url reached MigrateControlPlane")
	}
	if store.id.Server != "http://192.0.2.1:8010" {
		t.Fatalf("server changed: %s", store.id.Server)
	}
	if !health.last.ControlPlaneURLRejected || health.last.LastDrift != "control_plane_url_rejected" {
		t.Fatalf("want control_plane_url_rejected, got %+v", health.last)
	}
}

func TestReconcileHTTPSRetargetMigrates(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	b := pintest.New(t, "")
	var got string
	r := &Reconciler{
		Clients:  staticPolicy{&fakePolicy{state: signedRetargetState("https://192.0.2.1:8443", b)}},
		Identity: &fakeStore{id: ports.Identity{DeviceID: "d", DeviceToken: "t", Server: "http://192.0.2.1:8010"}},
		Pin:      func() (pin.Pin, error) { return b.Pin, nil },
		MigrateControlPlane: func(ctx context.Context, newURL string) (func() error, error) {
			got = newURL
			return func() error { return nil }, nil
		},
	}
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got != "https://192.0.2.1:8443" {
		t.Fatalf("https retarget not attempted, got %q", got)
	}
}

func TestReconcileRefusesUnsignedHTTPSRetarget(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	b := pintest.New(t, "")
	migrated := false
	health := &fakeHealth{}
	store := &fakeStore{id: ports.Identity{DeviceID: "d", DeviceToken: "t", Server: "http://192.0.2.1:8010"}}
	r := &Reconciler{
		Clients: staticPolicy{&fakePolicy{state: domain.DesiredState{
			Version:         1,
			ControlPlaneURL: "https://192.0.2.1:8443",
		}}},
		Identity: store,
		Health:   health,
		Pin:      func() (pin.Pin, error) { return b.Pin, nil },
		MigrateControlPlane: func(ctx context.Context, newURL string) (func() error, error) {
			migrated = true
			return nil, nil
		},
	}
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if migrated {
		t.Fatal("unsigned https retarget must not migrate")
	}
	if len(health.last.Refused) != 1 || health.last.Refused[0] != "control_plane:unsigned" {
		t.Fatalf("refused=%v", health.last.Refused)
	}
}

func TestReconcileRefusesHTTPSRetargetWithoutPin(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	b := pintest.New(t, "")
	migrated := false
	r := &Reconciler{
		Clients:  staticPolicy{&fakePolicy{state: signedRetargetState("https://192.0.2.1:8443", b)}},
		Identity: &fakeStore{id: ports.Identity{DeviceID: "d", DeviceToken: "t", Server: "http://192.0.2.1:8010"}},
		Pin:      func() (pin.Pin, error) { return pin.Pin{}, errors.New("no appliance pin") },
		MigrateControlPlane: func(ctx context.Context, newURL string) (func() error, error) {
			migrated = true
			return nil, nil
		},
	}
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if migrated {
		t.Fatal("retarget without pin must not migrate")
	}
}

type refusingTrust struct{}

func (refusingTrust) Observe(ctx context.Context) (bool, string, error) { return false, "", nil }
func (refusingTrust) Apply(ctx context.Context, t domain.TrustPolicy) error {
	return &pin.Refusal{Code: "ca:bad_signature", Reason: "test"}
}

func TestReconcileReportsRefusalAndPinState(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	pol := &fakePolicy{state: domain.DesiredState{
		Version: 2,
		Trust:   domain.TrustPolicy{CACertPEM: "forged"},
	}}
	health := &fakeHealth{}
	r := &Reconciler{
		Clients:  staticPolicy{pol},
		Identity: &fakeStore{id: ports.Identity{DeviceID: "d", DeviceToken: "t", Server: "https://192.0.2.1:8443"}},
		Trust:    refusingTrust{},
		Health:   health,
		Pin:      func() (pin.Pin, error) { return pin.Pin{}, nil },
	}
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(pol.last.Refused) != 1 || pol.last.Refused[0] != "ca:bad_signature" {
		t.Fatalf("ack must report the refused CA, got %+v", pol.last.Refused)
	}
	if pol.last.AppliancePin != "pinned" {
		t.Fatalf("appliance_pin=%q want pinned", pol.last.AppliancePin)
	}

	// Next tick: nothing refused, and an agent without a pin says so (needs agent update).
	pol.state.Trust = domain.TrustPolicy{}
	r.Pin = func() (pin.Pin, error) { return pin.Pin{}, errors.New("no appliance pin") }
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(pol.last.Refused) != 0 || pol.last.AppliancePin != "missing" {
		t.Fatalf("want no refusal and appliance_pin=missing, got %+v / %q", pol.last.Refused, pol.last.AppliancePin)
	}
}

// F-002: an answer that did not come over the pinned HTTPS channel does not replace what the
// last authenticated answer ordered. The tray keeps getting the authenticated gateway, the RBI
// launch is not opened, and drift is still repaired against the authenticated sections.
func TestUnauthenticatedAnswerKeepsLastAuthenticatedSections(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	b := pintest.New(t, "")
	net := &fakeNet{mode: "none"}
	health := &fakeHealth{}
	pol := &fakePolicy{state: domain.DesiredState{
		Version: 2,
		Network: domain.NetworkPolicy{ProxyMode: "direct", GatewayHost: "198.51.100.79", HTTPPort: 80},
	}}
	r := &Reconciler{
		Clients:  staticPolicy{pol},
		Identity: &fakeStore{id: ports.Identity{DeviceToken: "t", Server: "https://198.51.100.79:8443"}},
		Network:  net,
		Health:   health,
		Pin:      func() (pin.Pin, error) { return b.Pin, nil },
	}
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !net.applied || r.LastDesired().Network.GatewayHost != "198.51.100.79" {
		t.Fatalf("authenticated proxy not applied: %+v", r.LastDesired().Network)
	}

	pol.plain = true
	pol.state = domain.DesiredState{
		Version:   3,
		Network:   domain.NetworkPolicy{ProxyMode: "direct", GatewayHost: "203.0.113.66", HTTPPort: 3128},
		RBILaunch: &domain.RBILaunch{ID: "x1", URL: "https://203.0.113.66/login"},
	}
	net.applied, net.mode = false, "none" // the user removed the proxy meanwhile
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := r.LastDesired().Network; got.GatewayHost != "198.51.100.79" || got.HTTPPort != 80 {
		t.Fatalf("an unauthenticated answer replaced the gateway: %+v", got)
	}
	if r.lastRBILaunchID != "" {
		t.Fatalf("an unauthenticated rbi_launch was opened (id %q)", r.lastRBILaunchID)
	}
	if !net.applied || net.mode != "direct" {
		t.Fatalf("drift was not repaired against the authenticated proxy: %+v", net)
	}
	want := map[string]bool{"network:unauthenticated": true, "rbi_launch:unauthenticated": true}
	if len(health.last.Refused) != len(want) {
		t.Fatalf("refused=%v want %v", health.last.Refused, want)
	}
	for _, code := range health.last.Refused {
		if !want[code] {
			t.Fatalf("refused=%v want %v", health.last.Refused, want)
		}
	}
}

// W5 WIN11 sitting: observe() reads the installed interception CA through this method; the live
// enforcer must keep providing it or the diff never installs a CA the box adds later.
var _ interface{ ObserveInterception() string } = (*trust.Enforcer)(nil)

// AG-07: an agent that refused every unsigned section (no pin, plain channel) holds no proxy
// order at all. An empty desired network is not "proxy OK": the console showed such PCs on the path.
func TestRefusedNetworkIsNotProxyOK(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	health := &fakeHealth{}
	pol := &fakePolicy{plain: true, state: domain.DesiredState{
		Version: 2,
		Network: domain.NetworkPolicy{ProxyMode: "direct", GatewayHost: "198.51.100.79", HTTPPort: 80},
	}}
	r := &Reconciler{
		Clients:  staticPolicy{pol},
		Identity: &fakeStore{id: ports.Identity{DeviceToken: "t", Server: "http://198.51.100.79:8010"}},
		Network:  &fakeNet{mode: "none"},
		Health:   health,
		Pin:      func() (pin.Pin, error) { return pin.Pin{}, errors.New("no appliance pin") },
	}
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(pol.last.Refused) == 0 || pol.last.AppliancePin != "missing" {
		t.Fatalf("want a refused network and appliance_pin=missing, got %+v / %q", pol.last.Refused, pol.last.AppliancePin)
	}
	if pol.last.ProxyOK || health.last.ProxyOK {
		t.Fatalf("proxy_ok must be false while no proxy order is held, got ack %+v", pol.last)
	}
}

// AG-07: an authenticated answer with no network section gives no proxy order either.
func TestEmptyDesiredNetworkIsNotProxyOK(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	b := pintest.New(t, "")
	pol := &fakePolicy{state: domain.DesiredState{Version: 2}}
	r := &Reconciler{
		Clients:  staticPolicy{pol},
		Identity: &fakeStore{id: ports.Identity{DeviceToken: "t", Server: "https://198.51.100.79:8443"}},
		Network:  &fakeNet{mode: "none"},
		Pin:      func() (pin.Pin, error) { return b.Pin, nil },
	}
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if pol.last.ProxyOK {
		t.Fatalf("proxy_ok must be false for an empty desired network, got %+v", pol.last)
	}
}

// Round 2: proxy_mode "none" (the appliance has no client gateway address) gives the PC no proxy:
// it is off the path, so proxy_ok is false. The frozen baseline is proxy_mode=direct.
func TestProxyModeNoneIsNotProxyOK(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	b := pintest.New(t, "")
	pol := &fakePolicy{state: domain.DesiredState{Version: 2, Network: domain.NetworkPolicy{ProxyMode: "none"}}}
	r := &Reconciler{
		Clients:  staticPolicy{pol},
		Identity: &fakeStore{id: ports.Identity{DeviceToken: "t", Server: "https://198.51.100.79:8443"}},
		Network:  &fakeNet{mode: "none"},
		Pin:      func() (pin.Pin, error) { return b.Pin, nil },
	}
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if pol.last.ProxyOK {
		t.Fatalf("proxy_ok must be false for proxy_mode none, got %+v", pol.last)
	}
}
