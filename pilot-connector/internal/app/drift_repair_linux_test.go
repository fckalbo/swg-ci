//go:build linux

package app

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/browser"
	lt "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy/linuxpolicytest"
)

// W7-LINUX L2 N4 (parity rows 8, 10, 21): "repaired on drift" through a real tick. The
// linuxpolicy tests show one apply repairs each place; these show the shared reconciler sees a
// change made by hand on the PC, counts it in the report (drift_count) and names the repair in its
// journal, applies again in that tick, and that the next tick finds the place back as the agent
// set it. The report itself shows the repaired PC: the reconciler checks the PC again after it
// acts. Same rig as row 20 (plane_mode_linux_test.go): the real Linux enforcers on a fake OS.

const chromePolicy = "/etc/opt/chrome/policies/managed/amastan.json"

func newDriftRig(t *testing.T) *planeRig {
	t.Helper()
	g := newPlaneRig(t)
	g.agent.app.Reconciler.Browser = browser.NewLinuxEnforcer(g.host)
	if n := g.settle(t, gwLinked, 2); n > 2 {
		t.Fatalf("the PC never reached the Linked gateway; /etc/environment:\n%s", g.env(t))
	}
	// One more tick so the report the drift tick is compared with is a clean one.
	g.agent.tick(t)
	if last := g.linked.lastAck(t); !last.ProxyOK || !last.BrowserOK {
		t.Fatalf("before any drift: proxy_ok=%v browser_ok=%v (drift %q)", last.ProxyOK, last.BrowserOK, last.LastDrift)
	}
	return g
}

func TestLinuxTableDeletedByHandIsLoadedAgainByTheNextTick(t *testing.T) {
	g := newDriftRig(t)
	want := g.run.Table()
	g.run.SetTable("") // nft delete table inet amastan_agent, by a local admin
	loads := len(g.run.CallsTo("nft -f -"))

	g.agent.tick(t)
	if got := len(g.run.CallsTo("nft -f -")); got != loads+1 {
		t.Fatalf("the drift tick loaded the table %d times, want once", got-loads)
	}
	if g.run.Table() != want {
		t.Fatalf("the table loaded again is not the one the agent set:\n%s\nwant:\n%s", g.run.Table(), want)
	}
	g.agent.tick(t)
	if got := len(g.run.CallsTo("nft -f -")); got != loads+1 {
		t.Fatalf("the tick after the repair loaded the table again (%d loads): the repair did not hold", got-loads)
	}
}

// recJournal records the reconciler's actions (the local audit journal), tick by tick.
type recJournal struct{ results []domain.ActionResult }

func (j *recJournal) Append(_ context.Context, r domain.ActionResult) error {
	j.results = append(j.results, r)
	return nil
}

// since lists the action types recorded from index from on.
func (j *recJournal) since(from int) []domain.ActionType {
	var out []domain.ActionType
	for _, r := range j.results[from:] {
		if r.OK {
			out = append(out, r.Type)
		}
	}
	return out
}

func has(types []domain.ActionType, want domain.ActionType) bool {
	for _, t := range types {
		if t == want {
			return true
		}
	}
	return false
}

// repairedInOneTick: the shared reconciler checks the PC again after it acts, so the report of the
// drift tick shows the repaired PC (CTO ruling W7 N4 ASSERT). The drift is proven by what that
// tick did and said: (a) the place is put back exactly as the agent set it, (b) the report counts
// the drift (drift_count +1), (d) the journal names the repair action for that place; and (c) the
// next tick changes nothing and reports the place in place with the count unchanged.
func (g *planeRig) repairedInOneTick(t *testing.T, action domain.ActionType, read func() string, want string, ok func(domain.TelemetrySummary) bool) {
	t.Helper()
	j := &recJournal{}
	g.agent.app.Reconciler.Journal = j
	before := g.linked.lastAck(t).DriftCount

	g.agent.tick(t)
	if got := read(); got != want {
		t.Fatalf("(a) the drift tick did not put the place back as the agent set it:\n%s\nwant:\n%s", got, want)
	}
	drift := g.linked.lastAck(t)
	if drift.DriftCount != before+1 {
		t.Fatalf("(b) drift_count %d after the drift tick, want %d (the drift seen before the repair)", drift.DriftCount, before+1)
	}
	if got := j.since(0); !has(got, action) {
		t.Fatalf("(d) the drift tick's journal %v does not name the repair %s", got, action)
	}

	mark := len(j.results)
	g.agent.tick(t)
	next := g.linked.lastAck(t)
	if got := j.since(mark); has(got, action) {
		t.Fatalf("(c) the tick after the repair repaired again (%v): the repair did not hold", got)
	}
	if !ok(next) || next.DriftCount != drift.DriftCount {
		t.Fatalf("(c) the tick after the repair: in place=%v drift_count=%d (want true, %d), last drift %q",
			ok(next), next.DriftCount, drift.DriftCount, next.LastDrift)
	}
	if got := read(); got != want {
		t.Fatalf("(c) the tick after the repair changed the place:\n%s", got)
	}
}

func TestLinuxProxyBlockRemovedByHandIsPutBackByTheNextTick(t *testing.T) {
	g := newDriftRig(t)
	want := g.env(t)
	lt.WriteFile(t, g.host.Root, "/etc/environment", "PATH=\"/usr/bin:/bin\"\n") // the agent's block taken out
	g.repairedInOneTick(t, domain.ActionApplyProxy, func() string { return g.env(t) }, want,
		func(s domain.TelemetrySummary) bool { return s.ProxyOK })
}

func TestLinuxChromePolicyEditedByHandIsPutBackByTheNextTick(t *testing.T) {
	g := newDriftRig(t)
	want := lt.ReadFile(t, g.host.Root, chromePolicy)
	edited := strings.Replace(want, gwLinked+":80", "203.0.113.66:3128", 1)
	if edited == want {
		t.Fatalf("the Chrome policy does not name the gateway:\n%s", want)
	}
	if err := os.WriteFile(filepath.Join(g.host.Root, chromePolicy), []byte(edited), 0o644); err != nil {
		t.Fatal(err)
	}
	g.repairedInOneTick(t, domain.ActionApplyBrowser, func() string { return lt.ReadFile(t, g.host.Root, chromePolicy) }, want,
		func(s domain.TelemetrySummary) bool { return s.BrowserOK })
}
