package health

import (
	"context"
	"errors"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// stuckNet is a PC whose proxy cannot be set: Apply fails and Observe still reads "none".
type stuckNet struct{}

func (stuckNet) Observe(context.Context) (string, string, error) { return "none", "", nil }
func (stuckNet) Apply(context.Context, domain.NetworkPolicy) error {
	return errors.New("proxy write denied")
}

// W7-HEALTH-FAKE-OK: runtime-status.json said "overall":"ok" after every heartbeat, even when the
// proxy was off. It must say what the checks found.
func TestRuntimeStatusOverallIsDegradedWhenTheProxyIsOff(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	r := &Reconciler{
		Clients: staticPolicy{&fakePolicy{state: domain.DesiredState{
			Version: 3,
			Network: domain.NetworkPolicy{ProxyMode: "direct", GatewayHost: "192.0.2.79", HTTPPort: 80},
		}}},
		Identity: &fakeStore{id: ports.Identity{DeviceToken: "t", Server: "https://192.0.2.79:8443"}},
		Network:  stuckNet{},
	}
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	rs, err := state.LoadRuntimeStatus()
	if err != nil {
		t.Fatal(err)
	}
	if rs.LastHeartbeat == "" {
		t.Fatal("precondition: the heartbeat was accepted, runtime-status.json must be written")
	}
	if rs.ProxyOK {
		t.Fatal("precondition: proxy_ok must be false")
	}
	if rs.Overall != "degraded" {
		t.Fatalf("runtime-status overall=%q with proxy_ok=false, want degraded", rs.Overall)
	}
}

func TestRuntimeStatusOverallIsOKWhenEveryCheckPasses(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	r := &Reconciler{
		Clients: staticPolicy{&fakePolicy{state: domain.DesiredState{
			Version: 3,
			Network: domain.NetworkPolicy{ProxyMode: "direct", GatewayHost: "192.0.2.79", HTTPPort: 80},
		}}},
		Identity: &fakeStore{id: ports.Identity{DeviceToken: "t", Server: "https://192.0.2.79:8443"}},
		Network:  &fakeNet{mode: "direct"},
		Trust:    trustedCA{},
	}
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	rs, err := state.LoadRuntimeStatus()
	if err != nil {
		t.Fatal(err)
	}
	if !rs.ProxyOK || !rs.CAOK || !rs.DNSOK || !rs.BrowserOK {
		t.Fatalf("precondition: every check passes, got %+v", rs)
	}
	if rs.Overall != "ok" {
		t.Fatalf("runtime-status overall=%q with every check ok, want ok", rs.Overall)
	}
}

// trustedCA is a PC whose CA is in the trust store.
type trustedCA struct{}

func (trustedCA) Observe(context.Context) (bool, string, error)   { return true, "", nil }
func (trustedCA) Apply(context.Context, domain.TrustPolicy) error { return nil }
