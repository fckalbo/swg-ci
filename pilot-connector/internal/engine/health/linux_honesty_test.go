//go:build linux

package health

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/browser"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/dns"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/firewall"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/network"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy"
	lt "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy/linuxpolicytest"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
)

type recJournal struct{ results []domain.ActionResult }

func (j *recJournal) Append(_ context.Context, r domain.ActionResult) error {
	j.results = append(j.results, r)
	return nil
}

func (j *recJournal) of(t domain.ActionType) []domain.ActionResult {
	var out []domain.ActionResult
	for _, r := range j.results {
		if r.Type == t {
			out = append(out, r)
		}
	}
	return out
}

// linuxOrder is what the appliance sends a Linux PC (sidecar build_desired_state shape).
func linuxOrder(gateway string) domain.DesiredState {
	return domain.DesiredState{
		Version: 7,
		Network: domain.NetworkPolicy{ProxyMode: "direct", GatewayHost: gateway, HTTPPort: 80, HTTPSPort: 443,
			Bypass: []string{"localhost", "127.0.0.1", "<local>"}, LockUserChanges: true},
		DNS:      domain.DNSPolicy{Mode: "nrpt", ResolverHost: gateway},
		Firewall: domain.FirewallPolicy{Enabled: true, ApprovedDNS: []string{"192.0.2.53"}},
		Browser: domain.BrowserPolicy{
			Chrome:  map[string]any{"DnsOverHttpsMode": "off"},
			Firefox: map[string]any{"DnsOverHttpsMode": "off", "DNSOverHTTPS": `{"Enabled":false,"Locked":true}`},
		},
	}
}

// linuxTick wires a reconciler with the real Linux enforcers on a fake host (a temporary root and
// fake nft / dconf / apt-config / systemctl), so a whole tick runs without touching this machine.
func linuxTick(t *testing.T, order domain.DesiredState) (*Reconciler, *fakePolicy, *recJournal, *linuxpolicy.Host, *lt.Runner) {
	t.Helper()
	stateDir := t.TempDir()
	t.Setenv("PILOT_STATE_DIR", stateDir)
	t.Setenv("HOME", t.TempDir())
	h, run := lt.New(t)
	h.StateDir = stateDir
	lt.WriteFile(t, h.Root, "/etc/environment", "PATH=\"/usr/bin:/bin\"\n")
	if err := os.MkdirAll(filepath.Join(h.Root, "etc/apt/apt.conf.d"), 0o755); err != nil {
		t.Fatal(err)
	}
	pol := &fakePolicy{state: order}
	journal := &recJournal{}
	r := &Reconciler{
		Clients:  staticPolicy{pol},
		Identity: &fakeStore{id: ports.Identity{DeviceToken: "t", Server: "https://192.0.2.79:8443"}},
		Network:  network.NewLinuxEnforcer(h),
		DNS:      dns.NewLinuxEnforcer(h),
		Firewall: firewall.NewLinuxEnforcer(h),
		Browser:  browser.NewLinuxEnforcer(h),
		Journal:  journal,
		Health:   &fakeHealth{},
	}
	return r, pol, journal, h, run
}

// W7-LINUX L2, end to end on the Linux build: one tick sets the proxy, the browser policy, the
// nftables table and the DNS intent, every one is journalled as done, and the ack says ok because
// every place reads back, with nothing refused. (P1a's version of this test asserted the four
// *:unsupported_os refusals that this work removes.)
func TestLinuxTickSetsWhatWindowsSetsAndAcksOK(t *testing.T) {
	r, pol, journal, h, run := linuxTick(t, linuxOrder("192.0.2.79"))
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, typ := range []domain.ActionType{domain.ActionApplyProxy, domain.ActionApplyDNS, domain.ActionApplyFirewall, domain.ActionApplyBrowser} {
		res := journal.of(typ)
		if len(res) != 1 || !res[0].OK {
			t.Errorf("%s: want one successful action, got %+v", typ, res)
		}
	}
	ack := pol.last
	if !ack.ProxyOK || !ack.DNSOK || !ack.BrowserOK {
		t.Errorf("ack proxy_ok=%v dns_ok=%v browser_ok=%v, want all true", ack.ProxyOK, ack.DNSOK, ack.BrowserOK)
	}
	if len(ack.Refused) != 0 || ack.LastDrift != "" {
		t.Errorf("nothing refused, no drift left: refused=%v last_drift=%q", ack.Refused, ack.LastDrift)
	}
	if run.Table() == "" {
		t.Error("the nftables table must be loaded")
	}
	if !strings.Contains(lt.ReadFile(t, h.Root, "/etc/environment"), `http_proxy="http://192.0.2.79:80"`) {
		t.Error("/etc/environment must carry the proxy")
	}

	// Second tick: everything reads back, nothing is applied again.
	journal.results = nil
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, res := range journal.results {
		if res.Type != domain.ActionNoop && res.Type != domain.ActionReportHealth {
			t.Errorf("nothing drifted, nothing to apply, got %+v", res)
		}
	}
	if !pol.last.ProxyOK {
		t.Error("second tick: proxy_ok must stay true")
	}
}

func TestLinuxTickRepairsDriftWithinOneReconcile(t *testing.T) {
	r, pol, journal, h, _ := linuxTick(t, linuxOrder("192.0.2.79"))
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(h.Root, "etc/opt/chrome/policies/managed/amastan.json")); err != nil {
		t.Fatal(err)
	}
	journal.results = nil
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if res := journal.of(domain.ActionApplyProxy); len(res) != 1 || !res[0].OK {
		t.Fatalf("the drift must be applied in this tick: %+v", res)
	}
	if !pol.last.ProxyOK || pol.last.DriftCount == 0 {
		t.Fatalf("repaired in one reconcile: proxy_ok=%v drift_count=%d", pol.last.ProxyOK, pol.last.DriftCount)
	}
}

func TestLinuxTickWriterFailureKeepsProxyNotOK(t *testing.T) {
	r, pol, journal, h, _ := linuxTick(t, linuxOrder("192.0.2.79"))
	// The apt file's place is taken by a folder: that writer fails on every tick.
	lt.WriteFile(t, h.Root, "/etc/apt/apt.conf.d/99zz-amastan-proxy/keep", "x")
	for i := 0; i < 2; i++ {
		if err := r.Once(context.Background()); err != nil {
			t.Fatal(err)
		}
		if pol.last.ProxyOK {
			t.Fatalf("tick %d: a writer that fails keeps proxy_ok false", i+1)
		}
	}
	if res := journal.of(domain.ActionApplyProxy); len(res) == 0 || res[len(res)-1].OK {
		t.Fatalf("the failed apply must be journalled as failed: %+v", res)
	}
}

func TestLinuxTickWithoutNftablesNamesIt(t *testing.T) {
	r, pol, _, _, run := linuxTick(t, linuxOrder("192.0.2.79"))
	run.Missing["nft"] = true
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !contains(pol.last.Refused, "firewall:unsupported_no_nftables") {
		t.Fatalf("refused=%v: want firewall:unsupported_no_nftables so the console can say why", pol.last.Refused)
	}
	if !pol.last.ProxyOK {
		t.Error("the proxy does not depend on nft: proxy_ok must still be true")
	}
}

// Observe has no desired state; a gateway move is seen from the report the appliance accepted, so
// the proxy follows it on the next tick (honest limit: one tick late).
func TestLinuxTickFollowsAGatewayMoveOnTheNextTick(t *testing.T) {
	r, pol, _, h, _ := linuxTick(t, linuxOrder("192.0.2.79"))
	h.Now = func() time.Time { return time.Now().Add(-time.Minute) }
	if err := r.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	pol.state = linuxOrder("198.51.100.7")
	for i := 0; i < 2; i++ {
		if err := r.Once(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	env := lt.ReadFile(t, h.Root, "/etc/environment")
	if !strings.Contains(env, `http_proxy="http://198.51.100.7:80"`) || strings.Contains(env, "192.0.2.79:80") {
		t.Fatalf("the proxy must follow the move:\n%s", env)
	}
	if !pol.last.ProxyOK {
		t.Fatal("after the move is applied proxy_ok is true")
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
