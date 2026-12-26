//go:build linux

package app

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/controlplane"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/firewall"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/network"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy"
	lt "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy/linuxpolicytest"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// W7-LINUX L1, parity row 20: Isolated / Linked follows the desired state.
//
// Plane isolation is an appliance switch (Network / swg-admin; Isolated needs two NICs). For the
// agent, switching it moves the data role to another address: the appliance then sends a new
// box-signed control_plane_url (the :8443 role on the new data address) and a new gateway_host in
// the pinned desired state. The agent has no plane-mode code of its own, on Windows as on Linux:
// it follows those two values. These tests prove that on Linux with the shared reconciler, the
// real migration (5 s authenticated probe, atomic state.json rename) and the real Linux proxy and
// nftables code, against a fake OS (no real /etc, no nft call). The proxy and the firewall end
// on the address the desired state names, never on the address the agent happened to dial.
//
// What these tests cannot show: a real second NIC, a real nft ruleset and a real GNOME session
// following the move (Lab L).

const (
	gwLinked   = "198.51.100.79"  // the data address while the planes share one NIC
	gwIsolated = "198.51.100.179" // the data address on its own NIC after Isolated
)

type planeRig struct {
	b        pintest.Bundle
	linked   *fakeAppliance // :8443 role on the Linked data address
	isolated *fakeAppliance // :8443 role on the Isolated data address
	agent    *agentRig
	host     *linuxpolicy.Host
	run      *lt.Runner
}

func newPlaneRig(t *testing.T) *planeRig {
	t.Helper()
	g := &planeRig{b: pintest.New(t, "")}
	leaf := g.b.CA.ServerCert(t)
	g.linked = newFakeAppliance(t, &leaf)
	g.isolated = newFakeAppliance(t, &leaf)
	g.linked.serve(sectionsFor(gwLinked))
	g.agent = enrolledAgent(t, g.linked.srv.URL, &g.b, g.b.CAPEM)
	// The service's state dir is 0700 (`amastan-agent run` makes it so); the harness made it with
	// the host's umask (as in controlplane_linux_test.go newMoveRig).
	if err := os.Chmod(state.Dir(), 0o700); err != nil {
		t.Fatal(err)
	}

	// The real Linux enforcers on a fake OS. Their own ledger lives in the agent's state folder,
	// next to runtime-status.json, as on a PC. Applies are dated a minute back so the report of
	// the same test second counts as newer (on a PC a tick is 30 s).
	g.host, g.run = lt.New(t)
	g.host.StateDir = state.Dir()
	g.host.Now = func() time.Time { return time.Now().Add(-time.Minute) }
	lt.WriteFile(t, g.host.Root, "/etc/environment", "PATH=\"/usr/bin:/bin\"\n")
	g.agent.app.Reconciler.Network = network.NewLinuxEnforcer(g.host)
	g.agent.app.Reconciler.Firewall = firewall.NewLinuxEnforcer(g.host)
	return g
}

// switchTo makes the appliance answer as after the operator's switch: the order names the new
// data address and the signed control-plane URL on it. Both listeners send it, as the old address
// keeps answering until the agent has moved.
func (g *planeRig) switchTo(gateway string, to *fakeAppliance) {
	order := sectionsFor(gateway)
	order.Version = 8
	order.ControlPlaneURL = to.srv.URL
	order.ControlPlaneURLSignature = pintest.SignControlPlaneURL(g.b.Key, to.srv.URL)
	g.linked.serve(order)
	g.isolated.serve(order)
}

// settle runs ticks until the PC is on gateway (proxy and firewall) or n ticks have run. The
// Linux proxy learns a new gateway from the last accepted report, so the move takes two ticks.
func (g *planeRig) settle(t *testing.T, gateway string, n int) int {
	t.Helper()
	for i := 1; i <= n; i++ {
		g.agent.tick(t)
		if strings.Contains(g.env(t), gateway+":80") && strings.Contains(g.run.Table(), gateway) {
			return i
		}
	}
	return n + 1
}

func (g *planeRig) env(t *testing.T) string {
	t.Helper()
	return lt.ReadFile(t, g.host.Root, "/etc/environment")
}

func (g *planeRig) server(t *testing.T) string {
	t.Helper()
	id, err := g.agent.app.Store.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return id.Server
}

// onlyGateway: the proxy and the firewall name want, and nothing is left of other.
func (g *planeRig) onlyGateway(t *testing.T, want, other string) {
	t.Helper()
	env, table := g.env(t), g.run.Table()
	if !strings.Contains(env, `http_proxy="http://`+want+`:80"`) {
		t.Fatalf("/etc/environment does not name the gateway %s:\n%s", want, env)
	}
	if strings.Contains(env, other) {
		t.Fatalf("/etc/environment still names the old gateway %s:\n%s", other, env)
	}
	if !strings.Contains(table, want) {
		t.Fatalf("the nft table does not allow the gateway %s:\n%s", want, table)
	}
	if strings.Contains(table, other) {
		t.Fatalf("the nft table still allows the old gateway %s:\n%s", other, table)
	}
}

func TestLinuxLinkedToIsolatedAndBackFollowsTheDesiredState(t *testing.T) {
	g := newPlaneRig(t)

	// Linked: one tick puts the PC on the Linked gateway.
	if n := g.settle(t, gwLinked, 2); n > 2 {
		t.Fatalf("the PC never reached the Linked gateway; /etc/environment:\n%s", g.env(t))
	}
	g.onlyGateway(t, gwLinked, gwIsolated)

	// Isolated: the control plane moves to the new data address, then the proxy and the firewall.
	g.switchTo(gwIsolated, g.isolated)
	if n := g.settle(t, gwIsolated, 3); n > 3 {
		t.Fatalf("after Isolated the PC did not reach %s in 3 ticks; /etc/environment:\n%s\nnft:\n%s",
			gwIsolated, g.env(t), g.run.Table())
	}
	if want, _ := controlplane.ValidateBaseURL(g.isolated.srv.URL); g.server(t) != want {
		t.Fatalf("control plane %q, want the signed Isolated address %q", g.server(t), want)
	}
	g.onlyGateway(t, gwIsolated, gwLinked)
	if last := g.isolated.lastAck(t); !last.ProxyOK {
		t.Fatalf("the report on the Isolated address says proxy_ok=false (drift %q)", last.LastDrift)
	}
	stateIsWholeAndPrivate(t)

	// Back to Linked: the same path the other way.
	g.switchTo(gwLinked, g.linked)
	if n := g.settle(t, gwLinked, 3); n > 3 {
		t.Fatalf("after Linked again the PC did not reach %s in 3 ticks; /etc/environment:\n%s", gwLinked, g.env(t))
	}
	if want, _ := controlplane.ValidateBaseURL(g.linked.srv.URL); g.server(t) != want {
		t.Fatalf("control plane %q, want the signed Linked address %q", g.server(t), want)
	}
	g.onlyGateway(t, gwLinked, gwIsolated)
	stateIsWholeAndPrivate(t)
}

// The gateway comes from the desired state, never from the address the agent dialled (the
// appliance's own Host): the fake appliance answers on 127.0.0.1, the order names gwLinked.
func TestLinuxGatewayIsTheDesiredOneNotTheDialledAddress(t *testing.T) {
	g := newPlaneRig(t)
	g.settle(t, gwLinked, 2)
	dialled := g.linked.srv.Listener.Addr().String()
	host := dialled[:strings.LastIndex(dialled, ":")]
	if env := g.env(t); strings.Contains(env, `http_proxy="http://`+host) {
		t.Fatalf("the proxy was set to the dialled address %s:\n%s", host, env)
	}
	g.onlyGateway(t, gwLinked, gwIsolated)
}

// A move order whose signature names another address is refused: the agent stays on the Linked
// control plane and reports control_plane_url_rejected (the shared rule, proven on Linux).
func TestLinuxIsolatedMoveWithABadSignatureIsRefused(t *testing.T) {
	g := newPlaneRig(t)
	g.settle(t, gwLinked, 2)
	before := g.server(t)
	order := sectionsFor(gwLinked)
	order.Version = 8
	order.ControlPlaneURL = g.isolated.srv.URL
	order.ControlPlaneURLSignature = pintest.SignControlPlaneURL(g.b.Key, "https://203.0.113.66:8443")
	g.linked.serve(order)
	g.agent.tick(t)
	if g.server(t) != before {
		t.Fatalf("a move with a bad signature took the agent to %s", g.server(t))
	}
	if last := g.linked.lastAck(t); last.LastDrift != "control_plane_url_rejected" {
		t.Fatalf("drift %q, want control_plane_url_rejected", last.LastDrift)
	}
	if fetches, _ := g.isolated.counts(); fetches != 0 {
		t.Fatalf("the agent fetched orders from the unsigned address %d times", fetches)
	}
}
